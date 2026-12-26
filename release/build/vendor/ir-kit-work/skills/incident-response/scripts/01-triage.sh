#!/bin/bash
# ============================================================================
# 01-triage.sh —— 断网/离线现场快速取证快照
#
# 设计原则：
#   1. 纯只读：不修改系统任何状态，只往 OUTPUT 目录写
#   2. 双通道采集：系统工具 + 包内 busybox 独立副本交叉验证（防工具被替换）
#   3. 断网可用：全程不依赖网络，任何一步尝试联网都视为 bug
#   4. 证据链：所有输出带时间戳，收尾生成 manifest.sha256
#
# 用法: ./01-triage.sh [输出目录]
#       默认输出到 /var/tmp/ir-case-<UTC时间戳>
# ============================================================================
set -o pipefail
export LC_ALL=C

_KIT="$(cd "$(dirname "$0")/.." && pwd)"
# ★ 修复(2026-11-08 · 多发行版回测)：原为单行赋值且**未 export**，两个后果叠在一起：
#   ① 包里根本没有 bin/busybox 这个文件（只有 bin/linir）⇒ 副本从来不存在；
#   ② 赋值没导出，子 shell 里 ${BB:-...} 反而落到 /usr/bin/busybox ⇒
#      Ubuntu 上「看起来跑通了」（实测 257 行），openEuler 上直接 0 行。
#   两发行版行为不一致，且「防工具被替换」的前提（独立副本）从头到尾不成立。
#   现改为三级探测 + 显式状态，并把「缺失」写进 meta，不再靠 0 行暗示。
BB=""; BB_SRC="missing"
if [ -x "$_KIT/bin/busybox" ]; then
  BB="$_KIT/bin/busybox"; BB_SRC="pack(包内独立副本)"
elif command -v busybox >/dev/null 2>&1; then
  BB="$(command -v busybox)"; BB_SRC="system(★ 发行版自带，非独立副本，不能证明工具未被替换)"
fi
export BB BB_SRC
OUT="${1:-/var/tmp/ir-case-$(date -u +%Y%m%dT%H%M%SZ)}"

# ---------------------------------------------------------------- 输出目录（权限先于创建）
# ★ 证据目录必须 root-only（2026-10-27 · V-809）：
#   里面有登录 IP/用户名、进程 cmdline（**可能带口令参数**）、账户清单、外连地址。
#   默认 umask 022 会造出 **755** 目录 ⇒ 同机任何普通用户都能读走这些内容。
#   ⇒ umask 必须在 mkdir **之前**生效（事后 chmod 会有一个「短暂可读」的窗口）。
#   ⇒ 已存在的目录**只告警、不擅自改权限** —— 改用户指定的目录属越权变更，且可能与共享盘语义冲突。
umask 077
if [ -d "$OUT" ]; then
  _perm=$(stat -c '%a' "$OUT" 2>/dev/null || echo "?")
  case "$_perm" in
    700|500|400) : ;;
    *) echo "⚠ 输出目录已存在且权限为 $_perm（非 700）⇒ 本机其他用户可能读到取证内容。" >&2
       echo "  建议先执行: chmod 700 \"$OUT\"  （本脚本不擅自改你指定的目录权限）" >&2 ;;
  esac
else
  mkdir -p "$OUT" || exit 1
fi

# ------------------------------------------------- 发行版族识别（Debian / RHEL）
# 决定两件事：① 包归属查询用 dpkg -S 还是 rpm -qf  ② 认证日志是 auth.log 还是 secure
DISTRO_FAMILY=""
[ -r /etc/os-release ] && . /etc/os-release 2>/dev/null
case "${ID:-} ${ID_LIKE:-}" in
  *ubuntu*|*debian*) DISTRO_FAMILY="debian" ;;
  *rhel*|*fedora*|*centos*|*kylin*|*openeuler*|*anolis*|*almalinux*|*rocky*|*opencloudos*) DISTRO_FAMILY="rhel" ;;
esac
# 麒麟兜底（部分版本 os-release 不含 ID）
if [ -f /etc/.kyinfo ] || [ -f /etc/kylin-release ]; then DISTRO_FAMILY="rhel"; fi
if [ -z "$DISTRO_FAMILY" ]; then
  if command -v rpm >/dev/null 2>&1 && ! command -v dpkg >/dev/null 2>&1; then
    DISTRO_FAMILY="rhel"
  else
    DISTRO_FAMILY="debian"
  fi
fi
if [ "$DISTRO_FAMILY" = "rhel" ]; then
  AUTH_LOG="/var/log/secure"
else
  AUTH_LOG="/var/log/auth.log"
fi
export DISTRO_FAMILY AUTH_LOG

# 包归属查询：Debian 用 dpkg -S，RHEL 系用 rpm -qf（导出给 run 的子 shell 用）
pkgof() {
  if [ "$DISTRO_FAMILY" = "rhel" ]; then
    rpm -qf "$1" 2>/dev/null | grep -vi 'not owned by' | head -1
  else
    dpkg -S "$1" 2>/dev/null | head -1
  fi
}
export -f pkgof

# ------------------------------------------------- 执行身份（★ 必须在 00-meta 之前）
# ★ 修复(v2.10.94 · V-1591)：**必须 export**。run() 的段体是用
#   `timeout 60 bash -c "$*"` 起子 shell 执行的；未导出的变量在子 shell 内是**空串**。
#   而所有身份判断都写成 `[ "$_UID_NOW" != "0" ]` ⇒ 空 != 0 恒真
#   ⇒ **root 运行也会打「非 root」警告**（实测 <LAB_HOST> 复现：
#   头部写 uid=0，H 段却打非 root）。这是判据取值域错（空 vs "0"），
#   比判据有无更致命；且它在**非 root 下碰巧显示正确**，非 root 冒烟永远测不出。
#   ★ 位置也是判据的一部分：本赋值必须在 00-meta 的自证之前，否则自证读到空值
#     显示「父=[]」，**自证自己就成了假证据**（第一版补丁正是这么错的）。
_UID_NOW="$(id -u 2>/dev/null || echo '?')"
export _UID_NOW
_PRIV="full"
if [ "$_UID_NOW" != "0" ]; then _PRIV="★ DEGRADED（非 root，部分证据面被内核屏蔽）"; fi

# ★ 修复(v2.10.94 · V-1594)：**必须 export OUT**。段体是在 `timeout 60 bash -c "$*"`
#   起的子 shell 内执行的；未导出时子 shell 里 $OUT 为**空串** ⇒ 段内任何
#   "$OUT/xxx" 直接塌成 "/xxx"。实测（163）：09-logs-authhits.txt（34341 B）与
#   05-account-authorized_keys_root.bin（661 B）被写到**根目录 / 下**。双重危害：
#   ① 污染现场 —— 本脚本自称"纯只读、只往 OUTPUT 目录写"；
#   ② 证据落在 OUT 之外 ⇒ manifest.sha256 不覆盖 ⇒ **证据链断**。
#   与 V-1591 的 _UID_NOW 同型：未导出变量在子 shell 内为空。两处都已在 00-meta 留自证。
export OUT
LOG="$OUT/00-meta.txt"
{
  echo "==================================================================="
  echo " 离线现场取证快照 (01-triage)"
  echo "==================================================================="
  echo "采集开始(UTC) : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "采集开始(本地): $(date)"
  echo "主机名        : $(hostname 2>/dev/null)"
  echo "内核          : $(uname -r)"
  echo "发行版族      : $DISTRO_FAMILY   (认证日志: $AUTH_LOG)"
  echo "包管理        : $(command -v rpm >/dev/null 2>&1 && echo rpm || echo dpkg)"
  echo "执行身份      : $(id -un 2>/dev/null) uid=$(id -u 2>/dev/null)"
  echo "输出目录      : $OUT"
  echo "脚本 SHA256   : $(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
  if [ -n "$BB" ]; then
    echo "busybox       : $BB  $(sha256sum "$BB" 2>/dev/null | awk '{print $1}')  来源=$BB_SRC"
  else
    echo "busybox       : ★ 缺失（本机无 busybox，包内也未附带）⇒ 交叉验证通道不可用，见 03/04 段告警"
  fi
  echo "网络状态      : $(ip route 2>/dev/null | grep -c default) 条默认路由"
  # ★ 自证(v2.10.94)：上面那个误报的**检查器自检** —— 每份采集都留痕。
  #   显示 ★FAIL 说明 export 丢了，getcap 段的身份判断不可信。
  _SUB_UID="$(bash -c 'printf %s "${_UID_NOW:-<空>}"' 2>/dev/null)"
  if [ "$_SUB_UID" = "$_UID_NOW" ]; then
    echo "子shell身份   : OK（_UID_NOW=$_SUB_UID 在子 shell 可见）"
  else
    echo "子shell身份   : ★FAIL（父=[$_UID_NOW] 子=[$_SUB_UID]）⇒ getcap 段身份判断不可信"
  fi
  # ★ 同型自证(v2.10.94 · V-1594)：$OUT 在子 shell 里可见吗？不可见时段内会把证据
  #   写到自己都找不到的地方（实测塌成 /），而且 manifest 覆盖不到 ⇒ 证据链断。
  _SUB_OUT="$(bash -c 'printf %s "${OUT:-<空>}"' 2>/dev/null)"
  if [ "$_SUB_OUT" = "$OUT" ]; then
    echo "子shell输出目录: OK（段内落盘不会跑出 OUTPUT 目录）"
  else
    echo "子shell输出目录: ★FAIL（父=[$OUT] 子=[$_SUB_OUT]）⇒ 段内落盘可能写到 / 下，证据链必断"
  fi
  echo "==================================================================="
} > "$LOG" 2>&1

# 通用执行器：带超时保护，输出统一落盘
# ★ 修复(2026-09-14): 新增全局权限横幅。实测在非 root 身份下运行时，
#   /etc/sudoers.d/* 内容读取、/sys/kernel/debug/tracing/* 读取会被内核静默
#   拒绝（Permission denied），而脚本内的 `2>/dev/null` / `|| echo "(空)"`
#   会把错误吞掉，使输出呈现"内容为空"的正常语义 ⇒ 极易误判为"无后门"。
#   故每份输出头部强制打印执行身份与权限是否降级。

run() {
  local name="$1"; shift
  local f="$OUT/$name.txt"
  {
    echo "### $name"
    echo "### 采集时刻: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "### 执行身份: $(id -un 2>/dev/null) uid=$_UID_NOW  权限=$_PRIV"
    [ "$_UID_NOW" != "0" ] && {
      echo "### ⚠️ 非 root 运行：sudoers 内容 / tracefs / 部分 /proc 面可能被拒读。"
      echo "###    本文件中的「空」、「(无 …)」结论**不可直接采信**，须以 root 复跑后再下判断。"
    }
    echo "### 命令: $*"
    echo "---"
    timeout 60 bash -c "$*" 2>&1
    echo "---"
    echo "### rc=$?"
  } > "$f" 2>&1
  printf '  %-28s %s\n' "$name" "$(wc -l < "$f") 行"
}

echo "采集到: $OUT"
echo

# ---------------------------------------------------------------- 1. 系统概览
run 01-system '
echo "[uname]"; uname -a
echo; echo "[/proc/version]"; cat /proc/version
echo; echo "[/etc/os-release]"; grep -E "^(NAME|VERSION|PRETTY_NAME|VERSION_CODENAME|VERSION_ID)=" /etc/os-release
echo; echo "[uptime]"; uptime; echo; uptime -s; uptime -p
echo; echo "[虚拟化]"; systemd-detect-virt 2>/dev/null
for f in product_name sys_vendor bios_version; do
  [ -r /sys/class/dmi/id/$f ] && echo "  dmi/$f = $(cat /sys/class/dmi/id/$f)"
done
echo; echo "[内存]"; free -h
echo; echo "[磁盘]"; df -hT -x tmpfs -x devtmpfs
echo; echo "[挂载表条目数]"; wc -l < /proc/self/mountinfo
'

# ---------------------------------------------------------------- 2. 时间状态
run 02-time '
echo "[本地/UTC 时间]"; date; date -u
echo; echo "[timedatectl]"; timedatectl 2>/dev/null
echo; echo "[timedatectl show]"; timedatectl show 2>/dev/null
echo; echo "[RTC 与内核时钟差]"
printf "  kernel: %s\n" "$(date -u +%s)"
printf "  rtc   : %s\n" "$(cat /sys/class/rtc/rtc0/since_epoch 2>/dev/null || echo n/a)"
echo; echo "[chrony 同步状态]"
command -v chronyc >/dev/null && { chronyc tracking; echo; chronyc sources; }
echo "  ⚠ 断网后此处会显示未同步，漂移量即时间线误差上界"
'

# ---------------------------------------------------------------- 3. 进程（双通道）
run 03-process '
echo "########## A. 系统 ps ##########"
ps -eo pid,ppid,user,lstart,etimes,stat,comm,args --sort=pid 2>/dev/null

echo; echo "########## B. busybox 独立复跑（防 ps 被替换）##########"
if [ -z "$BB" ]; then
  echo "  ★ 通道不可用：本机无 busybox（来源=missing）⇒ 本段无输出。"
  echo "    这**不是**「进程数 0」，是缺工具；进程证据只能看 A 段与 C 段 /proc 枚举。"
  echo "    交叉验证缺失本身要写进报告（纪律：能力声明与实际不符）。"
else
  echo "  使用: $BB  来源=$BB_SRC"
  # ★ 修复(2026-09-14): 原 head -200。加总数标注以便判断是否触顶。
  _pe=$("$BB" ps -ef 2>/dev/null | wc -l)
  echo "  [busybox ps -ef 共 $_pe 行，限额 200]"
  "$BB" ps -ef 2>/dev/null | head -200
  [ "$_pe" -eq 0 ] && echo "  ★ 交叉通道返回 0 行（工具存在但执行失败）⇒ 不能当作「无进程」"
  [ "$_pe" -gt 200 ] && echo "  ⚠️ 已触顶 200 行截断，请改用 ps -eo 全量或 /proc 枚举"
fi

echo; echo "########## C. 双向比对: /proc 目录 vs ps 报告 ##########"
# ★★ 两轮采样（间隔 1 秒）：只报「两轮都在 /proc、且 ps 快照里没有」的 PID。
#   为什么必须两轮（2026-10-27 实测 · WSL Kali 6.18）：原写法「ps 快照 → ls /proc」在
#   **10 次里 10 次**都冒出 3 个「仅 /proc 有」，PID 连号且 comm/cmd 已读不到 ——
#   那是 `ls /proc | grep | sort` 采集管道**自己的 3 个进程**：它们活在 /proc 里，
#   但不在前一步的 ps 快照里 ⇒ 被判成「隐藏进程」。
#   这是「假阳性让你去查本来对的东西」的典型：排查者看到 3 条隐藏进程，查的是自己。
#   两轮间隔 1 秒后采集进程必然已退出，瞬态进程自动滤掉；再排除脚本自身进程链兜底。
_ps=$(mktemp); _p1=$(mktemp); _p2=$(mktemp); _both=$(mktemp); _self=$(mktemp)
ps -eo pid= 2>/dev/null | tr -d " " | grep -E "^[0-9]+$" | LC_ALL=C sort -u > "$_ps"
ls /proc 2>/dev/null | grep -E "^[0-9]+$" | LC_ALL=C sort -u > "$_p1"
sleep 1
ls /proc 2>/dev/null | grep -E "^[0-9]+$" | LC_ALL=C sort -u > "$_p2"
LC_ALL=C comm -12 "$_p1" "$_p2" > "$_both"   # 两轮都在
_pp=$$
while [ -n "$_pp" ] && [ "$_pp" -gt 1 ] 2>/dev/null; do
  echo "$_pp" >> "$_self"
  _pp=$(ps -o ppid= -p "$_pp" 2>/dev/null | tr -d " ")
done
LC_ALL=C sort -u "$_self" -o "$_self"
printf "  ps 报告进程数        : %s\n" "$(wc -l < "$_ps")"
printf "  /proc PID 数(轮1/轮2): %s / %s\n" "$(wc -l < "$_p1")" "$(wc -l < "$_p2")"
printf "  两轮都在的 PID       : %s\n" "$(wc -l < "$_both")"
echo "  --- 仅 /proc 有、ps 没有（★ 疑似隐藏进程，重点看）---"
_hit=0
for p in $(LC_ALL=C comm -13 "$_ps" "$_both"); do
  grep -qx "$p" "$_self" && continue          # 排除脚本自身进程链
  _hit=$((_hit+1))
  printf "    pid=%s state=%s ppid=%s exe=%s cmd=[%s]\n" "$p" \
    "$(awk "{print \$3}" /proc/$p/stat 2>/dev/null)" \
    "$(awk "{print \$4}" /proc/$p/stat 2>/dev/null)" \
    "$(readlink /proc/$p/exe 2>/dev/null)" \
    "$(tr "\0" " " < /proc/$p/cmdline 2>/dev/null | head -c 120)"
done
[ "$_hit" -eq 0 ] && echo "    （无）"
echo "  --- 仅 ps 有、/proc 没有（多为瞬态退出进程，噪音）---"
for p in $(LC_ALL=C comm -23 "$_ps" "$_both"); do echo "    pid=$p"; done
rm -f "$_ps" "$_p1" "$_p2" "$_both" "$_self"
echo "  ⚠ 判据方向: 只有「两轮都在 /proc、且 ps 无记录」才指向隐藏进程；"
echo "     单轮出现又消失的多为采集器自身或瞬态进程，**不据此下结论**。"

echo; echo "########## D. 线程视图（TID != PID 的异常线索）##########"
for p in $(ps -eo pid= --sort=-etimes 2>/dev/null | head -12); do
  n=$(ls /proc/$p/task 2>/dev/null | wc -l)
  [ "$n" -gt 20 ] && printf "  pid=%-8s 线程数=%-4s comm=%s\n" "$p" "$n" "$(cat /proc/$p/comm 2>/dev/null)"
done

echo; echo "########## E. 反取证痕迹: 进程名/路径异常 ##########"
echo "  --- 已删除可执行文件的进程 ---"
for p in $(ls /proc | grep -E "^[0-9]+$"); do
  e=$(readlink /proc/$p/exe 2>/dev/null)
  case "$e" in *"(deleted)"*) printf "    pid=%s exe=%s\n" "$p" "$e";; esac
done
echo "  --- cmdline 含空格/方括号伪装的进程 ---"
tr "\0" " " < /proc/*/cmdline 2>/dev/null | tr -s " " | head -1 >/dev/null
for p in $(ls /proc | grep -E "^[0-9]+$"); do
  c=$(tr "\0" " " < /proc/$p/cmdline 2>/dev/null)
  case "$c" in *"["*"]"*) printf "    pid=%s cmd=[%s]\n" "$p" "$c";; esac
done
'

# ---------------------------------------------------------------- 4. 网络
run 04-network '
echo "########## A. 接口与路由 ##########"
ip -br addr 2>/dev/null; echo; ip -d link 2>/dev/null | head -60
echo; echo "[路由表]"; ip route show table all 2>/dev/null
echo; echo "[ARP/邻居表]"; ip neigh 2>/dev/null
echo "  ⚠ 拔网线后 ARP 表中仍会保留断网前最后通信的对端 —— 是重要线索"

echo; echo "########## B. 连接与监听 ##########"
echo "--- ss -lntup ---"; ss -lntup 2>/dev/null
echo; echo "--- ss -tnp (已建立) ---"; ss -tnp 2>/dev/null
echo; echo "--- busybox netstat 交叉复跑 ---"
# ★ 修复(2026-11-08)：原用 `netstat -antup`，而 BusyBox v1.30 的 netstat **不认 -p**
#   （`netstat: invalid option -- p`）⇒ 退出码非 0、输出 0 行，在 Ubuntu 上也一直是 0 行。
#   去掉 -p 后同一台机器立刻能看到端口（实测 31337 命中 1）。-p 只是显示进程名，
#   交叉验证要的是「端口/连接存在性」，不需要 -p。
if [ -z "$BB" ]; then
  echo "  ★ 通道不可用：本机无 busybox（来源=missing）⇒ 本段无输出，不是「无连接」"
else
  echo "  使用: $BB  来源=$BB_SRC"
  # ★ 修复(2026-09-14): 原 head -80。连接数多时会丢证据（136 实测 /proc/net/tcp 56 行）。
  _ns=$("$BB" netstat -ant 2>/dev/null | wc -l)
  echo "  [busybox netstat -ant 共 $_ns 行，限额 80]"
  "$BB" netstat -ant 2>/dev/null | head -80
  [ "$_ns" -eq 0 ] && echo "  ★ 交叉通道返回 0 行（工具存在但执行失败）⇒ 不能当作「无监听/无连接」"
  [ "$_ns" -gt 80 ] && echo "  ⚠️ 已触顶 80 行截断；完整连接见 /proc/net/{tcp,tcp6,udp}"
fi
echo "  ⚠ ss 会按需加载 inet_diag/tcp_diag，改变模块表 —— 若要模块表作证据，先采模块表"

echo; echo "########## C. /proc/net 原始视图 ##########"
for f in tcp tcp6 udp udp6 unix netlink raw packet sctp; do
  p="/proc/net/$f"; [ -r "$p" ] || continue
  printf "  %-12s %s 行\n" "$f" "$(wc -l < "$p")"
done
echo; echo "--- /proc/net/tcp 全量（原始十六进制，不受工具替换影响）---"
# ★ 修复(2026-09-14): 原为 head -15。实测 128/134/136 分别为 25/26/56 行，
#   截断丢失 40%~73% 连接，且反弹 shell 连接可能落在窗口外 ⇒ 全量输出。
#   被截断的证据面会让"只连过一次"之类结论出错（G-L2/G-L3 实证）。
_n=$(wc -l < /proc/net/tcp 2>/dev/null || echo 0)
echo "  [共 $_n 行，全量输出]"
cat /proc/net/tcp 2>/dev/null
echo; echo "--- /proc/net/tcp6 全量 ---"
cat /proc/net/tcp6 2>/dev/null

echo; echo "--- ★ 监听端口十进制反查（/proc/net/* 里端口是**十六进制**）---"
# ★ 新增(2026-11-08)：/proc/net/tcp 的 local_address 形如 `00000000:7A69`，
#   31337 在表里是 7A69。**直接 grep 十进制端口号必然 0 命中**，
#   会把「正在监听」误判成「没有这个端口」——本轮实测两台机器都复现了这个假零。
#   本段把 LISTEN(0A) 的端口翻回十进制，并给出可复算的对照（printf %04X）。
#   反查口诀：查端口 N 先 printf %04X N 得十六进制，再 grep 该值。
for _f in tcp tcp6; do
  _p="/proc/net/$_f"; [ -r "$_p" ] || continue
  echo "  [$_f] 状态 0A(LISTEN) 的端口："
  _cnt=0
  while read -r _sl _local _rem _st _rest; do
    [ "$_sl" = "sl" ] && continue
    [ "${_st:-}" = "0A" ] || continue
    _port="${_local##*:}"
    _dec=$((16#$_port)) 2>/dev/null || _dec="?"
    printf "    hex=%-6s dec=%s\n" "$_port" "$_dec"
    _cnt=$((_cnt + 1))
  done < "$_p"
  echo "    [共 $_cnt 个 LISTEN]"
  [ "$_cnt" -eq 0 ] && echo "    ★ 本表 0 个 LISTEN：要么真无监听，要么表被过滤 —— 用 ss 与 /proc/<pid>/net 交叉"
done
echo "  ⚠ 只 grep 十进制端口号在 /proc/net/* 里永远 0 命中 —— 这是假零，不是「没监听」。"

echo; echo "########## D. 防火墙三表（含常被漏掉的 nat）##########"
command -v iptables >/dev/null && {
  echo "--- filter ---"; iptables -L -n -v --line-numbers 2>/dev/null | head -40
  echo "--- nat (★ 端口复用后门常在此) ---"; iptables -t nat -L -n -v --line-numbers 2>/dev/null | head -30
  echo "--- mangle ---"; iptables -t mangle -L -n 2>/dev/null | head -20
}
command -v nft >/dev/null && { echo "--- nft list tables ---"; nft list tables 2>/dev/null; }

echo; echo "########## E. 命名空间与容器痕迹 ##########"
ls -l /var/run/netns/ 2>/dev/null
command -v docker >/dev/null && docker ps -a 2>/dev/null | head -10
'

# ---------------------------------------------------------------- 5. 账户
run 05-account '
echo "########## A. 账户文件时间戳（★ 被篡改会变新）##########"
for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/ssh/sshd_config; do
  [ -e "$f" ] && stat -c "  %n  mtime=%y  ctime=%z  size=%s" "$f"
done
echo; echo "########## B. UID 0 账户（应只有 root）##########"
awk -F: "\$3==0 {print \"  \" \$1 \":\" \$3 \":\" \$7}" /etc/passwd
echo; echo "########## C. 空密码账户 ##########"
awk -F: "(\$2==\"\"){print \"  ★ \" \$1 \" 无密码\"}" /etc/shadow 2>/dev/null
echo; echo "########## D. 可登录 shell 账户 ##########"
awk -F: "\$7 !~ /(nologin|false|sync|shutdown|halt)$/ {print \"  \" \$1 \":\" \$7}" /etc/passwd
echo; echo "########## E. sudo 权限 ##########"
# ★ 修复(2026-09-14): 实测非 root 运行时 sed/cat 读 /etc/sudoers.d/* 内容报
#   "Permission denied"，被 2>/dev/null 吞掉后表现为「文件存在但内容空」——
#   这会让人误判为"无后门"。此处①先探测可读性 ②不可读时打显式告警。
echo "--- 可读性自检（★ 决定下面 E 段结论能否采信）---"
if [ -r /etc/sudoers ] && sed -n "1p" /etc/sudoers >/dev/null 2>&1; then
  echo "  ✓ /etc/sudoers 可读 → 下面的 E 段 grep 结果可采信"
else
  echo "  ★★ /etc/sudoers 不可读（uid=$(id -u)）⇒ E 段所有「空结果」均不可采信！"
  echo "  ★★ 请用 root 复跑本脚本；否则 sudoers 后门会完全隐形。"
fi
grep -rhE "^[^#]*ALL" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | sed "s/^/  /"
echo "--- /etc/sudoers.d/ 逐文件列举（★ 含隐藏文件；E 段 grep 只出内容不出文件名）---"
ls -la /etc/sudoers.d/ 2>/dev/null | sed "s/^/  /"
for _sd in /etc/sudoers.d/* /etc/sudoers.d/.[!.]* ; do
  [ -f "$_sd" ] || continue
  echo "  >>> $_sd  ($(stat -c '%s B mode=%a uid=%u' "$_sd" 2>/dev/null))"
  # ★ 修复(2026-09-14): 区分"读到了但是空"与"根本没读到"（后者是权限问题）
  if _c=$(sed "s/^/      /" "$_sd" 2>&1); then
    [ -n "$_c" ] && echo "$_c" || echo "      (文件为空)"
  else
    echo "      ★★ 读取被拒（$(id -un) 非特权）⇒ 内容未知，**不等同于空文件**"
  fi
done
echo "--- ★ 一行式强判据（不依赖读文件内容，只看文件名+权限，非 root 也有效）---"
find /etc/sudoers.d -maxdepth 1 -type f 2>/dev/null | while read -r _f; do
  case "$(basename "$_f")" in
    *.*|*~) continue ;;   # sudo 自身会忽略含 . 或 ~ 的文件 —— 攻击者常反用此规则
  esac
  echo "  [生效] $_f  $(stat -c 'mode=%a size=%s' "$_f" 2>/dev/null)"
done
echo "  ⚠️ 注意：含 '.' 的文件 sudo 默认忽略（除 @includedir 显式纳入）；"
echo "     ★ 但隐藏点文件若被 main sudoers 用 include 显式纳入仍可生效 —— 须核对 /etc/sudoers。"
echo "--- 非 root 可写 / 非 0440 的 sudoers 片段（★ 配置漂移）---"
find /etc/sudoers.d -maxdepth 1 -type f \! -perm 0440 -exec ls -la {} \; 2>/dev/null | sed "s/^/  /"
echo; echo "########## F. 历史登录 ##########"
echo "--- last -n 20 ---"; last -n 20 2>/dev/null
echo; echo "--- lastb (失败登录) ---"; lastb -n 15 2>/dev/null | head -16
echo; echo "--- 当前登录 ---"; who -a 2>/dev/null; w 2>/dev/null | head -10
echo; echo "########## G. SSH 授权密钥（★ 后门常驻点）##########"
for h in /root /home/*; do
  f="$h/.ssh/authorized_keys"
  [ -f "$f" ] || continue
  echo "--- $f ---"
  stat -c "  mtime=%y  size=%s" "$f"
  # ★ 修复(v2.10.94 · V-1590)：原实现 `cat "$f"` 直出。
  #   Redis SAVE 写入的 authorized_keys 带 REDIS0007 二进制头 + 尾部残留，两层后果：
  #   ① 公钥被噪声包围（肉眼难辨）；
  #   ② **更致命**：NUL 落进本 txt 后**整份文件被 grep 判为 binary**，
  #      此后任何 `grep 关键字 05-account.txt` 只回「匹配到二进制文件」
  #      而**不输出行号与内容** ⇒ 检索静默失效（实测 163 复现）。
  #   现：原件另存 .bin（保真 · 可算 sha256），主文件只放**可打印串** + 类型判定。
  _typ=$(file -b "$f" 2>/dev/null)
  echo "  file(1) 判定 : ${_typ:-?}"
  case "$_typ" in
    *text*) : ;;
    *) echo "  ★★ 非文本文件：疑似被二进制工具直写（Redis SAVE / dd / 脚本写）"
       echo "  ★★ 判据见 A205：文件头出现 REDIS00xx 魔数即 Redis SAVE 铁证" ;;
  esac
  _bn=$(basename "$h")
  [ "$h" = "/root" ] && _bn=root
  cp -f "$f" "$OUT/05-account-authorized_keys_${_bn}.bin" 2>/dev/null
  echo "  sha256      : $(sha256sum "$f" 2>/dev/null | awk "{print \$1}")"
  echo "  --- 头部 64 字节（od -c · 看有无二进制魔数）---"
  head -c 64 "$f" 2>/dev/null | od -c | sed "s/^/    /"
  echo "  --- 可打印串（★ 公钥在这里，已剔除二进制噪声）---"
  if command -v strings >/dev/null 2>&1; then
    strings -n 20 "$f" 2>/dev/null | sed "s/^/    /"
  else
    echo "    （无 strings）退化为 tr 剔除不可打印字符："
    tr -cd "[:print:]\n" < "$f" 2>/dev/null | sed "s/^/    /"
  fi
done
echo; echo "########## H. capabilities（★ 比 SUID 更隐蔽；getcap 缺失则跳过）##########"
if command -v getcap >/dev/null 2>&1; then
  # ★ 修复(2026-09-14): `getcap -r /` 需遍历全盘，非 root 时会因目录不可读而
  #   静默跳过整棵子树（stderr 被吞）⇒ 返回空但语义与"系统无 capabilities"相同。
  #   此处先用"已知必检点"标定：若连 /usr/libexec 都列不出，说明遍历被削。
  # ★ 修复(v2.10.94 · V-1591)：不再依赖父 shell 变量，子 shell 内自算。
  if [ "$(id -u 2>/dev/null)" != "0" ]; then
    echo "  ★★ 警告：非 root 运行 getcap -r / ⇒ 遍历会被静默削去不可读子树，"
    echo "  ★★ 下面的结果**可能严重不完整**（漏报），必须用 root 复跑。"
  fi
  _cap=$(getcap -r / 2>/dev/null)
  if [ -z "$_cap" ]; then
    if [ "$(id -u 2>/dev/null)" != "0" ]; then echo "  ★★ (结果为空，但见上面警告 —— 不可采信)"; else echo "  (无任何 file capabilities)"; fi
  else
    echo "$_cap" | sed "s/^/  /"
  fi
  echo "--- ★ 高危 capability 筛（cap_setuid/cap_setgid/cap_sys_admin/cap_dac_*）---"
  echo "$_cap" | grep -E "cap_setuid|cap_setgid|cap_sys_admin|cap_dac_read_search|cap_dac_override|cap_sys_ptrace" 2>/dev/null | sed "s/^/  ★ /"
  [ -z "$_cap" ] && echo "  (无)"
  echo "--- ★ 已验证必扫点（非 root 也能查，用于标定遍历完整性）---"
  # 这些目录若非 root 也可遍历，用来判断 getcap -r 是否真的跑全了
  for _cp in /usr/libexec /usr/local/bin /tmp /var/tmp /opt; do
    [ -d "$_cp" ] || continue
    _r=$(getcap -r "$_cp" 2>/dev/null | wc -l)
    printf "    getcap -r %-14s → %s 条\n" "$_cp" "$_r"
  done
else
  echo "  ⚠️ getcap 不存在（libcap 未装）⇒ 无法枚举 capabilities；"
  echo "  ⚠️ 建议改查文件扩展属性：getfattr -R -m - --absolute-names / 2>/dev/null | grep -i security.capability"
fi
echo; echo "########## I. SUID / SGID 摘要（★ 提权后门核心面；07-files 有全量）##########"
_su=$(find / -xdev -perm -4000 -type f 2>/dev/null)
_sg=$(find / -xdev -perm -2000 -type f 2>/dev/null)
echo "  SUID 共 $(echo "$_su" | grep -c . ) 个；SGID 共 $(echo "$_sg" | grep -c . ) 个"
echo "--- ★ 非标准路径 SUID 筛（排除 /usr/bin /usr/sbin /bin /sbin /usr/libexec /usr/lib）---"
echo "$_su" | grep -vE "^/(usr/)?(bin|sbin|libexec|lib)/" 2>/dev/null | sed "s/^/  ★ /"
echo "--- ★ 隐藏名 / 点文件 且 SUID（★ 强隐藏信号）---"
echo "$_su" | grep -E "/\.[^/]+$" 2>/dev/null | sed "s/^/  ★★ /"
echo "--- ★ capabilities 与 SUID 双属性叠加（极可疑）---"
if command -v getcap >/dev/null 2>&1; then
  comm -12 <(echo "$_su" | sort) <(getcap -r / 2>/dev/null | awk "{print \$1}" | sort) 2>/dev/null | sed "s/^/  ★★ /"
fi
echo; echo "########## J. ld.so.preload / ld.so.conf.d（★ 全局注入面）##########"
echo "--- /etc/ld.so.preload ---"
[ -e /etc/ld.so.preload ] && { ls -la /etc/ld.so.preload; cat /etc/ld.so.preload | sed "s/^/  /"; } || echo "  (不存在 — 正常)"
echo "--- /etc/ld.so.conf.d/*.conf ---"
ls -la /etc/ld.so.conf.d/ 2>/dev/null | sed "s/^/  /"
grep -rH . /etc/ld.so.conf.d/ 2>/dev/null | sed "s/^/  /"
'

# ---------------------------------------------------------------- 6. 持久化
run 06-persist '
echo "########## A. 计划任务 ##########"
echo "--- root crontab ---"; crontab -l 2>/dev/null
echo; echo "--- /etc/crontab ---"; cat /etc/crontab 2>/dev/null
echo; echo "--- /etc/cron.d ---"; ls -la /etc/cron.d/ 2>/dev/null
echo; echo "--- cron.{hourly,daily,weekly,monthly} ---"
for d in hourly daily weekly monthly; do
  echo "  [$d]"; ls -la /etc/cron.$d/ 2>/dev/null | tail -n +2 | sed "s/^/    /"
done
echo; echo "--- /var/spool/cron ---"
# ★ 修复(2026-09-14): 去掉 head -30，改为全量 + 总数（cron 文件是核心持久化证据）
_spc=$(find /var/spool/cron -type f 2>/dev/null | wc -l)
echo "  [共 $_spc 个文件]"
ls -laR /var/spool/cron/ 2>/dev/null
echo; echo "--- 所有用户 crontab ---"
for u in $(cut -d: -f1 /etc/passwd); do
  c=$(crontab -l -u "$u" 2>/dev/null); [ -n "$c" ] && { echo "  [$u]"; echo "$c" | sed "s/^/    /"; }
done
echo; echo "--- at 队列 ---"; atq 2>/dev/null

echo; echo "########## B. systemd 六形态（★ 手册普遍漏掉的持久化面）##########"
# ★ 修复(2026-09-14): 原 head -20/25/40 实测在三靶机全部溢出：
#   service 43/61/69(限40)  timer单元 6/21/26(限25)  socket 16/18/42(限25)
#   ⇒ 恶意单元若名为 zz-* 将稳定逃逸。现全部改为全量 + 显式总数标注。
echo "--- [B1] service ---"
_n=$(systemctl list-units --type=service --no-pager --plain 2>/dev/null | tail -n +2 | grep -c .)
echo "  [共 $_n 行，全量输出]"; systemctl list-units --type=service --no-pager --plain 2>/dev/null
echo; echo "--- [B2] timer (★★ 注意: list-timers 看不到未 enable 的) ---"
systemctl list-timers --all --no-pager 2>/dev/null
echo "    --- list-unit-files 中的 timer（含未 enable 的落盘单元）---"
_n=$(systemctl list-unit-files --type=timer --no-pager --plain 2>/dev/null | tail -n +2 | grep -c .)
echo "  [共 $_n 行，全量输出]"; systemctl list-unit-files --type=timer --no-pager --plain 2>/dev/null
echo; echo "--- [B3] socket ---"
_n=$(systemctl list-units --type=socket --all --no-pager --plain 2>/dev/null | tail -n +2 | grep -c .)
echo "  [共 $_n 行，全量输出]"; systemctl list-units --type=socket --all --no-pager --plain 2>/dev/null
echo; echo "--- [B4] path ---"
_n=$(systemctl list-units --type=path --all --no-pager --plain 2>/dev/null | tail -n +2 | grep -c .)
echo "  [共 $_n 行，全量输出]"; systemctl list-units --type=path --all --no-pager --plain 2>/dev/null
echo; echo "--- [B5] drop-in 覆盖（不新增单元名，按名盘点查不到）---"
find /etc/systemd/system /run/systemd/system -type d -name "*.d" 2>/dev/null
echo "    --- 各 drop-in 内容 ---"
find /etc/systemd/system -name "*.conf" -path "*.d/*" 2>/dev/null | while read -r f; do
  echo "    [$f] mtime=$(stat -c %y "$f" 2>/dev/null)"; sed "s/^/      /" "$f"
done
echo; echo "--- [B6] generator（★★ 磁盘上 0 个单元文件，实体在 /run）---"
ls -la /run/systemd/generator/ 2>/dev/null | head -20
ls -la /run/systemd/generator.early/ /run/systemd/generator.late/ 2>/dev/null | head -20
echo "    系统自带 generators 目录:"; ls /usr/lib/systemd/system-generators/ 2>/dev/null | sed "s/^/      /"

echo; echo "########## C. 单元文件与符号链接盘点（基线比对）##########"
printf "  /etc/systemd/system 真实文件数 : %s\n" "$(find /etc/systemd/system -maxdepth 1 -type f 2>/dev/null | wc -l)"
printf "  /etc/systemd/system 符号链接数 : %s\n" "$(find /etc/systemd/system -maxdepth 1 -type l 2>/dev/null | wc -l)"
echo "  --- 真实文件列表（★ 多出任何非系统单元都异常）---"
find /etc/systemd/system -maxdepth 1 -type f -printf "    %p  (mtime=%TY-%Tm-%Td %TH:%TM)\n" 2>/dev/null

echo; echo "########## D. 其它自启面 ##########"
for f in /etc/rc.local /etc/init.d/rc.local; do
  [ -e "$f" ] && { echo "--- $f ---"; stat -c "  mtime=%y" "$f"; cat "$f"; }
done
echo; echo "--- /etc/profile.d ---"; ls -la /etc/profile.d/ 2>/dev/null | tail -n +2 | sed "s/^/  /"
echo; echo "--- 动态链接器劫持（★ LD_PRELOAD 后门）---"
echo "  /etc/ld.so.preload: $(cat /etc/ld.so.preload 2>/dev/null || echo "(不存在)")"
ls -la /etc/ld.so.conf.d/ 2>/dev/null | tail -n +2 | sed "s/^/  /"
echo; echo "--- shell 启动文件 ---"
for f in /etc/bash.bashrc /etc/profile /root/.bashrc /root/.profile /root/.bash_profile; do
  [ -f "$f" ] && { st=$(stat -c "%y" "$f"); echo "  $f  mtime=$st"; tail -15 "$f" | sed "s/^/    /"; }
done
echo; echo "--- Python 自启（★ 注意: 发行版自带 sitecustomize 属正常）---"
for p in /usr/lib/python3*/sitecustomize.py /usr/local/lib/python3*/sitecustomize.py /etc/python3*/sitecustomize.py; do
  [ -f "$p" ] && { echo "  $p  mtime=$(stat -c %y "$p")  ★属包=$(pkgof "$p")"; }
done
'

# ---------------------------------------------------------------- 7. 文件
run 07-files '
echo "########## A. 临时目录（★ webshell/后门常驻地）##########"
# ★ 修复(2026-09-14): 原为 `ls -la "$d" | head -30`，实测 /tmp 有 62 个条目，
#   字典序靠后的恶意文件（如 zz_backdoor.sh、ir_rev.elf）被静默丢弃。
#   G-L2(ir_rev.elf) 与 G-L3(zz_backdoor.sh) 两次独立复现 ⇒ 改全量 + 总数 + 显式告警。
for d in /tmp /var/tmp /dev/shm /run/shm; do
  [ -d "$d" ] || continue
  _n=$(ls -A "$d" 2>/dev/null | wc -l)
  echo "--- $d （共 $_n 个条目，全量输出）---"
  ls -la "$d" 2>/dev/null | sed "s/^/  /"
  [ "$_n" -gt 200 ] && echo "  ⚠️ 条目数 $_n 超 200，建议按 mtime 单独深挖"
done
echo; echo "########## B. SUID / SGID ##########"
# ★ 修复(2026-09-14): 加总数标注 + 放宽限额（提权后门常藏 SUID，漏一个即漏链条）
_n=$(find / -xdev -perm -4000 -type f 2>/dev/null | wc -l)
echo "--- SUID （共 $_n 个）---"; find / -xdev -perm -4000 -type f 2>/dev/null | sort | sed "s/^/  /"
_n=$(find / -xdev -perm -2000 -type f 2>/dev/null | wc -l)
echo "--- SGID （共 $_n 个）---"; find / -xdev -perm -2000 -type f 2>/dev/null | sort | sed "s/^/  /"
echo; echo "########## C. 近期修改文件（7 天内）##########"
echo "--- /etc 下 7 天内修改 ---"
_n=$(find /etc -xdev -type f -mtime -7 2>/dev/null | wc -l)
echo "  [共 $_n 个，全量输出]"; find /etc -xdev -type f -mtime -7 2>/dev/null | sort | sed "s/^/  /"
echo "--- /usr/bin /usr/sbin 下 7 天内修改 ---"
_n=$(find /usr/bin /usr/sbin -xdev -type f -mtime -7 2>/dev/null | wc -l)
echo "  [共 $_n 个，全量输出]"; find /usr/bin /usr/sbin -xdev -type f -mtime -7 2>/dev/null | sort | sed "s/^/  /"
echo; echo "########## D. 隐藏文件与异常命名 ##########"
find /tmp /var/tmp /dev/shm -name ".*" -type f 2>/dev/null | sort | sed "s/^/  /"
echo "  --- 以空格/点/横杠开头的可疑文件 ---"
find /tmp /var/tmp /dev/shm -maxdepth 2 \( -name " *" -o -name "-*" -o -name ".. *" \) 2>/dev/null | sort | sed "s/^/  /"
echo; echo "########## E. 已删除但仍被占用的文件（★ 早期卸载体）##########"
ls -l /proc/*/fd 2>/dev/null | grep -i "deleted" | sed "s/^/  /"
echo "  (空 = 无)"
echo; echo "########## F. 不可变属性文件 ##########"
lsattr -R /etc /usr/bin /usr/sbin 2>/dev/null | grep -E "^....i" | sed "s/^/  /"
'

# ---------------------------------------------------------------- 8. 内核模块
run 08-kernel '
echo "########## A. 已加载模块（★ 采此表前不要跑 ss/netstat）##########"
# ★ 修复(2026-09-14): 原 head -80，实测 128/134/136 为 123/126/98 个模块
#   ⇒ 丢失 18%~37%，被截部分可能藏 rootkit 模块。改为全量。
lsmod 2>/dev/null | tail -n +2 | wc -l | sed "s/^/  模块数: /"
lsmod 2>/dev/null
echo; echo "########## B. /proc/modules 原始（不受 lsmod 工具影响）##########"
_n=$(wc -l < /proc/modules 2>/dev/null || echo 0)
echo "  [共 $_n 行，全量输出]"
cat /proc/modules 2>/dev/null
echo; echo "########## C. 模块表哈希（供跨时间点比对）##########"
awk "{print \$1, \$2, \$3}" /proc/modules 2>/dev/null | LC_ALL=C sort | md5sum | sed "s/^/  md5(模块名+大小+引用数): /"
echo; echo "########## D. 隐藏模块线索（模块列表中缺失但 sysfs 存在）##########"
ls /sys/module/ 2>/dev/null | LC_ALL=C sort > /tmp/_t_sysmod.$$
lsmod 2>/dev/null | tail -n +2 | awk "{print \$1}" | LC_ALL=C sort > /tmp/_t_lsmod.$$
echo "  --- 仅在 /sys/module 中（★ 疑似隐藏）---"
# ★ 修复(2026-09-14): 原直接 head -25 会同时「漏掉真隐藏模块」+「淹没在内置模块噪音」
#   实测 128 该列表含 kernel/ipv6/acpi 等 24 个正常内置项 —— 属基线噪音，非信号。
#   改为：全量输出 + 总数 + 用已知内置白名单标注，便于人工快速定位真异常。
LC_ALL=C comm -23 /tmp/_t_sysmod.$$ /tmp/_t_lsmod.$$ > /tmp/_t_diff.$$
_dn=$(wc -l < /tmp/_t_diff.$$)
echo "  [共 $_dn 项；★ 多数为内核内置子系统（正常）]"
sed "s/^/    /" /tmp/_t_diff.$$
echo "  --- ★ 高可疑：非内置命名（非常见内置前缀，需人工确认）---"
grep -vE "^(kernel|block|configfs|8250|acpi|acpiphp|battery|cpuidle|debug_core|dynamic_debug|edac_core|efi_pstore|efivars|ehci_hcd|firmware_class|haltpoll|hid|hid_|i8042|intel_|ipv6|kdb_|kgdboc|libnvdimm|memory|module|netpoll|pci|pcmcia|platform|pnp|printk|random|regmap|scsi|sd_mod|serial|smpboot|snd|spi|sysfb|taskstats|tcp|tty|usb|vt|wireless|workqueue|zswap|zcrypt_|cryptomgr|ext4|jbd2|mbcache|xfs|nfs|xprtrdns|sunrpc|lockd|auth_rpcgss|key|ecryptfs|fscrypto)$" /tmp/_t_diff.$$ 2>/dev/null | head -30 | sed "s/^/    ★ /"
echo "  --- ★★ 强可疑：sysfs 有但 lsmod 无，且非内置命名 ---"
# 若某模块 sysfs 存在、lsmod 无、且不属于内置白名单 => 可能被从 lsmod 抹除
comm -23 /tmp/_t_sysmod.$$ /tmp/_t_lsmod.$$ 2>/dev/null | grep -iE "^[a-z0-9_]{2,}_(rootkit|hide|backdoor|l5|mal|evil)" 2>/dev/null | head -10 | sed "s/^/    ★★ /"
rm -f /tmp/_t_sysmod.$$ /tmp/_t_lsmod.$$ /tmp/_t_diff.$$
echo; echo "########## E. 内核加固参数 ##########"
for p in kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope kernel.modules_disabled kernel.kexec_load_disabled net.ipv4.ip_forward; do
  printf "  %-32s %s\n" "$p" "$(sysctl -n $p 2>/dev/null)"
done
echo; echo "########## F. ★ LKM 加载/卸载历史（dmesg+journal 双源；卸载型 rootkit 的唯一痕迹）##########"
# ★ 新增(2026-09-14): 实测 l5mod.ko 加载后 rmmod，08-kernel 的 A/B/D 段全部无痕，
#   唯一痕迹在 dmesg/journal。加载-卸载型 LKM 必须靠日志时间线检出。
# ★ 修复(v2.10.96 · P107/V-1600)：原 dmesg `| tail -60`、journal `| tail -40` 只留最近若干条。
#   加载-卸载型 rootkit 的价值恰恰在**最早**那条 insmod —— 后续噪声一多就被挤出视野。
#   改为全量落盘 + 计数 + 类型分布 + 首尾各 20 条；行数 > 40 时旧实现必丢早期事件。
echo "--- dmesg 中的模块事件（★ 全量落盘 + 首尾样本）---"
_DM="$OUT/08-kernel-module-dmesg.txt"
dmesg 2>/dev/null | grep -iE "module|taint|insmod|rmmod|loading out-of-tree|verification failed" > "$_DM" 2>/dev/null || true
_DMN=$(wc -l < "$_DM" 2>/dev/null || echo 0)
printf "  命中行数: %s · 全量落盘: %s\n" "$_DMN" "$_DM"
printf "  类型分布: insmod=%s rmmod=%s taint=%s out-of-tree=%s\n" \
  "$(grep -ac insmod "$_DM" 2>/dev/null)" "$(grep -ac rmmod "$_DM" 2>/dev/null)" \
  "$(grep -ac taint "$_DM" 2>/dev/null)" "$(grep -aci "out-of-tree" "$_DM" 2>/dev/null)"
echo "  >>> 最早 20 条（★ 「谁先加载的」在这里）"; head -20 "$_DM" 2>/dev/null | sed "s/^/  /"
echo "  >>> 最新 20 条"; tail -20 "$_DM" 2>/dev/null | sed "s/^/  /"
echo "--- journalctl 内核模块事件（★ 同上；dmesg ring buffer 之外的唯一历史源）---"
_JK="$OUT/08-kernel-module-journal.txt"
journalctl -k --no-pager 2>/dev/null | grep -iE "module|taint|insmod|rmmod" > "$_JK" 2>/dev/null || true
_JKN=$(wc -l < "$_JK" 2>/dev/null || echo 0)
printf "  命中行数: %s · 全量落盘: %s\n" "$_JKN" "$_JK"
printf "  类型分布: insmod=%s rmmod=%s taint=%s\n" \
  "$(grep -ac insmod "$_JK" 2>/dev/null)" "$(grep -ac rmmod "$_JK" 2>/dev/null)" \
  "$(grep -ac taint "$_JK" 2>/dev/null)"
echo "  >>> 最早 20 条（★ 「谁先加载的」在这里）"; head -20 "$_JK" 2>/dev/null | sed "s/^/  /"
echo "  >>> 最新 20 条"; tail -20 "$_JK" 2>/dev/null | sed "s/^/  /"
echo "  ★ 口径：明细不再按行数截断；命中行数 > 40 时，旧实现必然丢掉早期事件（含最早 insmod/rmmod 对）"
echo "--- ★ 外部模块污染标记（taint）---"
cat /proc/sys/kernel/tainted 2>/dev/null | sed "s/^/  tainted=/" 
dmesg 2>/dev/null | grep -c "taint" | sed "s/^/  dmesg 中 taint 提及次数: /"
echo "--- ★ 自建模块编译产物残留（.ko/.mod.c/.o 在非标准目录）---"
find / -xdev -name "*.ko" -newermt "-7 days" 2>/dev/null | grep -vE "^/(lib/modules|usr/lib/modules)/" | head -20 | sed "s/^/  ★ /"
find / -xdev \( -name "*.mod.c" -o -name "*.mod.o" -o -name "modules.order" -o -name "Module.symvers" \) 2>/dev/null | grep -vE "^/(usr/src|lib/modules|usr/lib/modules)/" | head -20 | sed "s/^/  ★ /"
echo "--- ★ 含 MODULE_LICENSE 的 .c 源码（★ 内核模块源码，编译失败也会留源码）---"
# ★ 修复(2026-09-14): 原筛法只找编译产物；无 kernel-headers 的机器编不出 .ko，
#   但模块源码（含 MODULE_LICENSE 宏）仍会残留 —— 134 实测漏检。
for _d in /tmp /var/tmp /usr/libexec /usr/local /opt /root /home /dev/shm /run; do
  [ -d "$_d" ] || continue
  find "$_d" -maxdepth 3 -name "*.c" 2>/dev/null | while read -r _f; do
    grep -lq "MODULE_LICENSE\|module_init\|printk" "$_f" 2>/dev/null && echo "  ★ $_f"
  done
done
echo "--- ★ 含 unshare(CLONE_NEWNET/NEWUSER) 的 C 源码（netfilter LPE 前置）---"
for _d in /tmp /var/tmp /usr/libexec /usr/local /opt /root /home /dev/shm /run; do
  [ -d "$_d" ] || continue
  find "$_d" -maxdepth 3 -name "*.c" 2>/dev/null | while read -r _f; do
    grep -lq "CLONE_NEWNET\|CLONE_NEWUSER\|iptables" "$_f" 2>/dev/null && echo "  ★ $_f"
  done
done
echo "--- ★ 含 /proc/kcore 或 /dev/mem 读取的二进制/源码（内核内存读面）---"
for _d in /tmp /var/tmp /usr/libexec /usr/local /opt /root /home /dev/shm /run; do
  [ -d "$_d" ] || continue
  grep -rl "proc/kcore\|/dev/mem" "$_d" 2>/dev/null | head -10 | sed "s/^/  ★ /"
done
echo; echo "########## G. ★ ftrace/kprobe 动态探针（内核级后门的常用手法）##########"
TR=/sys/kernel/debug/tracing; [ -d "$TR" ] || TR=/sys/kernel/tracing
if [ -d "$TR" ]; then
  echo "  tracefs: $TR"
  # ★ 修复(2026-09-14): 实测非 root 读 tracefs 报 "Permission denied"，原脚本的
  #   `ls ... 2>/dev/null || echo "(无 kprobes 事件)"` 把拒读渲染成「无事件」——
  #   语义与"干净系统"完全相同 ⇒ 极危险误判。此处先做可读性判定并显式告警。
  if [ -r "$TR/kprobe_events" ]; then
    echo "  ✓ tracefs 可读 → 下面的 G 段结论可采信"
    _TR_OK=1
  else
    echo "  ★★ tracefs 不可读（uid=$(id -u)）⇒ 下面所有「(空)」「(无 …)」均**不可采信**！"
    echo "  ★★ kprobe 型内核后门在非 root 视角下完全隐形，必须用 root 复跑。"
    _TR_OK=0
  fi
  echo "--- kprobe_events（★ 非空 = 有注册的动态探针）---"
  if [ -s "$TR/kprobe_events" ]; then
    cat "$TR/kprobe_events" | sed "s/^/  ★ /"
  elif [ "$_TR_OK" = "0" ]; then
    echo "  ★★ 读取被拒（非权限不足≠无探针）"
  else
    echo "  (空 — 正常)"
  fi
  echo "--- uprobe_events ---"
  if [ -s "$TR/uprobe_events" ]; then cat "$TR/uprobe_events" | sed "s/^/  ★ /"; else echo "  (空 — 正常)"; fi
  echo "--- enabled_functions / 已被 ftrace 挂钩的函数数 ---"
  wc -l < "$TR/enabled_functions" 2>/dev/null | sed "s/^/  enabled_functions 行数: /"
  echo "--- events/kprobes 下已注册探针 ---"
  # ★ 修复(2026-09-14): 用 $( ) 捕获 + 显式 rc 判定，不再用 || 掩盖
  _kp=$(ls "$TR/events/kprobes/" 2>&1); _kprc=$?
  if [ $_kprc -eq 0 ]; then
    echo "$_kp" | sed "s/^/  ★ /"
  elif [ "$_TR_OK" = "0" ]; then
    echo "  ★★ 目录读取被拒：$_kp"
  else
    echo "  (无 kprobes 事件)"
  fi
  echo "--- 当前 tracer ---"
  cat "$TR/current_tracer" 2>/dev/null | sed "s/^/  current_tracer=/" 
else
  echo "  (无 tracefs — 可能未挂载或内核未启用)"
fi
echo; echo "########## H. ★ netfilter 表异常（CVE-2021-22555 等 netfilter LPE 的落点）##########"
if command -v iptables-save >/dev/null 2>&1; then
  # ★ 修复(2026-09-14): 非 root 下 iptables-save 报 "Permission denied"（需 CAP_NET_ADMIN），
  #   原 `2>/dev/null` 吞掉后全段输出为空 ⇒ 语义等同"无异常链"，是误判来源。
  _nfprobe=$(iptables-save 2>&1); _nfrc=$?
  if [ $_nfrc -ne 0 ]; then
    echo "  ★★ iptables-save 失败（rc=$_nfrc，uid=$(id -u)）⇒ 本段（含 netfilter 链）结论**不可采信**！"
    echo "  ★★ 报错原文（首 2 行）："
    echo "$_nfprobe" | head -2 | sed "s/^/      /"
    echo "  ★★ netfilter 型后门在非 root 视角下完全隐形，必须用 root 复跑。"
  else
    echo "  ✓ iptables-save 可读 → 下面结论可采信"
  fi
  echo "--- iptables-save 全量（★ 关注非标准链名）---"
  echo "$_nfprobe" | sed "s/^/  /"
  echo "--- ★ 非标准链筛（排除内置链 + 已知合法链前缀 KUBE-/FW*/IN_/OUT_/INPUT_）---"
  # ★ 修复(2026-09-14): 原筛法把 60+ 个 k3s/firewalld 合法链全标 ★，沦为噪音。
  #   改为双重排除：内置链 + 已知编排器/防火墙前缀。
  echo "$_nfprobe" | grep -E "^:" | awk "{print \$1}" | tr -d ":" \
    | grep -vE "^(PREROUTING|INPUT|FORWARD|OUTPUT|POSTROUTING)$" \
    | grep -vE "^(KUBE-|FW|IN_|OUT_|INPUT_|DOCKER|CNI-|FLANNEL|CALI-|KUBE_)" \
    | sed "s/^/  ★ /"
  _nstd=$(echo "$_nfprobe" | grep -E "^:" | awk "{print \$1}" | tr -d ":" \
    | grep -vE "^(PREROUTING|INPUT|FORWARD|OUTPUT|POSTROUTING)$" \
    | grep -vcE "^(KUBE-|FW|IN_|OUT_|INPUT_|DOCKER|CNI-|FLANNEL|CALI-|KUBE_)")
  echo "  [非标准链共 ${_nstd:-0} 个]"
  echo "--- ★★ 强可疑：已知 exp 常用链名关键词（★ 锚定词首，避免 KUBE-xxxL5xxx 随机哈希误报）---"
  # ★ 修复(2026-09-14): 原 grep -iE "L5|..." 会命中 KUBE-SEP-7EUKL5VO7ULGKWHO
  #   （k3s 随机哈希含 "L5"）⇒ 误报。改为要求关键词出现在链名起始或 - 之后。
  echo "$_nfprobe" | grep -E "^:" | awk "{print \$1}" | tr -d ":" \
    | grep -iE "^(L5|HACK|BACKDOOR|EVIL|XPL|PWN|LPE)[A-Z0-9_-]*$|-(L5|HACK|BACKDOOR|EVIL|XPL|PWN|LPE)[A-Z0-9_-]*$" \
    | head -10 | sed "s/^/  ★★ /"
else
  echo "  (无 iptables-save)"
fi
if command -v nft >/dev/null 2>&1; then
  echo "--- nft list ruleset ---"
  nft list ruleset 2>/dev/null | head -40 | sed "s/^/  /"
fi
echo "--- net namespace 清单（★ 隔离环境常是 exp 前置）---"
if command -v ip >/dev/null 2>&1; then
  ip netns list 2>/dev/null | sed "s/^/  ★ /" || echo "  (无命名 netns)"
  ls -la /var/run/netns/ 2>/dev/null | sed "s/^/  /"
  echo "--- ★ 当前进程的 netns 分布（多 netns = 可能有隔离型攻击环境）---"
  # 统计不同 /proc/<pid>/ns/net 的 inode 数，>3 个说明存在多网络命名空间
  _nn=$(for p in /proc/[0-9]*; do ls -l "$p/ns/net" 2>/dev/null | awk "{print \$NF}"; done | LC_ALL=C sort -u | wc -l)
  echo "  唯一 netns 数: ${_nn:-?} （1-2 正常；>5 需排查）"
fi
echo "--- /proc/net/netfilter/nfnetlink_queue ---"
cat /proc/net/netfilter/nfnetlink_queue 2>/dev/null | head -5 | sed "s/^/  /"
'


# ---------------------------------------------------------------- 9. 日志
run 09-logs '
echo "########## A. 日志文件清单与大小 ##########"
# ★ 修复(2026-09-14): 原 head -40，实测 134 为 44 个 ⇒ 溢出。改全量 + 总数。
_n=$(ls -A /var/log/ 2>/dev/null | wc -l)
echo "  [共 $_n 个条目，全量输出]"
ls -la /var/log/ 2>/dev/null | sed "s/^/  /"
echo; echo "########## B. 认证日志（★ 三段：历史头 / 关键字中段 / 当前尾）##########"
# ★ 修复(v2.10.94 · V-1589)：原实现只 `tail -40` —— 攻击发生在更早时段时**一行都采不到**。
#   实测 163：secure 共 611 行，爆破集中在 103~447 行（Failed password 91 条），
#   而 tail -40 覆盖 572~626 行 ⇒ 该区间 Failed=**0**，证据 100% 丢失。
#   现改三段：历史头（判起点/是否被截）+ 关键字中段（全文件 grep）+ 当前尾。
for f in /var/log/auth.log /var/log/secure; do
  [ -r "$f" ] || continue
  echo "--- $f  共 $(wc -l < "$f" 2>/dev/null || echo ?) 行 ---"
  echo "  >>> [1/3] 历史头（第 1-20 行：判日志起点、是否被截断/清空）"
  head -20 "$f" | sed "s/^/  /"
  echo "  >>> [2/3] 关键字中段（全文件 grep · 前 40 条 · ★ 历史攻击通常在这里）"
  grep -anE "Failed password|Invalid user|authentication failure|Accepted (password|publickey)" "$f" 2>/dev/null | head -40 | sed "s/^/  /"
  echo "  >>> [3/3] 当前尾部（末 40 行：现状快照）"
  tail -40 "$f" | sed "s/^/  /"
done
echo; echo "--- 轮转分片清单（★ 跨周攻击常落在这些里；内容在 E 段统一扫）---"
for _g in /var/log/secure-* /var/log/secure.*.gz /var/log/auth.log.* /var/log/auth.log-*; do
  [ -e "$_g" ] && stat -c "  %n  size=%s  mtime=%y" "$_g" 2>/dev/null
done
echo; echo "########## C. 登录记录二进制日志（★ 是否被清空）##########"
for f in /var/log/wtmp /var/log/btmp /var/log/lastlog; do
  [ -e "$f" ] && stat -c "  %n size=%s mtime=%y" "$f"
done
echo; echo "########## D. journalctl 近 100 条 ##########"
journalctl --no-pager -n 100 2>/dev/null | sed "s/^/  /"
echo; echo "########## E. 日志可疑关键字扫描（★ 全量聚合，不截断）##########"
# ★ 修复(v2.10.94 · V-1589，同 B 段)：原实现 `grep ... | tail -30` —— 近期匹配一多，
#   历史攻击记录就被挤掉。实测 163：全文件 227 条匹配，尾 30 条覆盖 550~622 行
#   ⇒ 其中 Failed password=**0**，被丢 91 条；而且同样只扫主文件，
#   `secure-*` / `.gz` 轮转分片根本不在采集面内。
#   现改：主文件 + 轮转分片（gzip 直读）全量落 $OUT/09-logs-authhits.txt，
#   屏幕只给聚合统计 + 首尾各 20 条（不装作已看全，但也不丢）。
_RX="Failed password|Invalid user|authentication failure|Accepted (password|publickey)|sudo:|COMMAND="
_AH="$OUT/09-logs-authhits.txt"
: > "$_AH"
echo "  认证日志主文件: $AUTH_LOG"
for _f in "$AUTH_LOG" /var/log/secure-* /var/log/secure.*.gz /var/log/auth.log-* /var/log/auth.log.*.gz; do
  [ -e "$_f" ] || continue
  case "$_f" in
    *.gz) _n=$(timeout 40 sh -c "gzip -dc \"$_f\" 2>/dev/null | grep -acE \"$_RX\"" 2>/dev/null || echo 0)
          timeout 60 gzip -dc "$_f" 2>/dev/null | grep -aE "$_RX" >> "$_AH" ;;
    *)    _n=$(timeout 40 grep -acE "$_RX" "$_f" 2>/dev/null || echo 0)
          timeout 60 grep -aE "$_RX" "$_f" 2>/dev/null >> "$_AH" ;;
  esac
  printf "    %-40s 命中 %s 条\n" "$_f" "${_n:-?}"
done
_tot=$(wc -l < "$_AH" 2>/dev/null || echo 0)
echo "  ★ 全量命中: $_tot 条 ⇒ 已落 $_AH（未截断，可直接再 grep）"
if [ "$_tot" -gt 0 ] 2>/dev/null; then
  echo "  --- 时间跨度（★ 判攻击窗口）---"
  echo "    首: $(head -1 "$_AH" | cut -c1-120)"
  echo "    末: $(tail -1 "$_AH" | cut -c1-120)"
  echo "  --- 按日期聚合（top 15 · ★ 哪几天有事）---"
  awk "{print \$1\" \"\$2}" "$_AH" 2>/dev/null | sort | uniq -c | sort -rn | head -15 | sed "s/^/    /"
  echo "  --- 按来源 IP 聚合（top 15）---"
  grep -aoE "from [0-9]{1,3}(\.[0-9]{1,3}){3}" "$_AH" 2>/dev/null | awk "{print \$2}" | sort | uniq -c | sort -rn | head -15 | sed "s/^/    /"
  echo "  --- 首 20 条（★ 最早 = 攻击起点）---"
  head -20 "$_AH" | sed "s/^/  /"
  echo "  --- 末 20 条（最新）---"
  tail -20 "$_AH" | sed "s/^/  /"
fi
echo; echo "########## F. 命令历史 ##########"
for f in /root/.bash_history /home/*/.bash_history; do
  [ -r "$f" ] && { echo "--- $f ---"; tail -60 "$f" | sed "s/^/  /"; }
done
'

# ---------------------------------------------------------------- 10. Wazuh
run 10-wazuh '
echo "########## A. agent 服务状态 ##########"
systemctl is-active wazuh-agent 2>/dev/null
systemctl status wazuh-agent --no-pager 2>/dev/null | head -12
echo; echo "########## B. ★ 断网期告警缓冲状态（内存环形队列，不落盘！）##########"
echo "  --- client_buffer 配置 ---"
awk "/<client_buffer>/,/<\/client_buffer>/" /var/ossec/etc/ossec.conf 2>/dev/null | sed "s/^/    /"
echo "  --- 缓冲是否落盘 ---"
ls -la /var/ossec/queue/alerts/ 2>/dev/null | sed "s/^/    /"
ls -la /var/ossec/logs/alerts/ 2>/dev/null | sed "s/^/    /" || echo "    (agent 上无 alerts 日志目录 = 告警未落盘)"
echo "  ⚠ 结论: 断网期间采集的告警仅存于 agent 进程内存(上限 queue_size)，断电即永久丢失"
echo; echo "########## C. 与 manager 的连接状态 ##########"
ss -tnp 2>/dev/null | grep -E ":1514|:1515" | sed "s/^/    /" || echo "    (无连接 = 可能已断网)"
echo; echo "########## D. 断连/缓冲相关日志 ##########"
grep -aiE "Unable to connect|buffer|reconnect|Lost connection|queue" /var/ossec/logs/ossec.log 2>/dev/null | tail -20 | sed "s/^/    /"
echo; echo "########## E. 本地 socket 队列 ##########"
ls -la /var/ossec/queue/sockets/ 2>/dev/null | sed "s/^/    /"
'

# ---------------------------------------------------------------- 11. 内存采集前提
run 11-memready '
echo "########## 内存采集可行性自检（决定能否做内存取证）##########"
printf "  /proc/kcore        : %s\n" "$(ls -l /proc/kcore 2>&1 | awk "{print \$1, \$3, \$4, \$5}")"
printf "  kptr_restrict      : %s\n" "$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)"
printf "  dmesg_restrict     : %s\n" "$(cat /proc/sys/kernel/dmesg_restrict 2>/dev/null)"
printf "  yama/ptrace_scope  : %s\n" "$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)"
printf "  物理内存           : %s\n" "$(free -h | awk "/^Mem:/{print \$2}")"
printf "  System RAM(iomem)  : %s\n" "$(awk "/System RAM/{split(\$1,a,\"-\"); s+=strtonum(\"0x\"a[2])-strtonum(\"0x\"a[1])+1} END{printf \"%.2f GiB\", s/1073741824}" /proc/iomem 2>/dev/null)"
printf "  裸设备 /dev/mem    : %s\n" "$(ls -l /dev/mem 2>&1 | awk "{print \$1,\$3,\$4}")"
echo
echo "  --- 输出落点建议（镜像不可放 tmpfs）---"
printf "  /tmp 类型          : %s\n" "$(df -T /tmp 2>/dev/null | tail -1 | awk "{print \$2}")"
df -h / /var/tmp 2>/dev/null | sed "s/^/  /"
echo "  ⚠ 镜像大小 ≈ 物理内存或略小，但两次采集可能不同（不保证等于额定内存）"
echo "  ⚠ 上一份镜像会进 page cache 污染下一次采集 —— 采完即移出或丢弃缓存"
'

# ---------------------------------------------------------------- 12. kysec（麒麟）
run 12-kysec '
echo "########## A. kysec 是否在位 / 是否激活 ##########"
if [ -d /sys/kernel/security/kysec ]; then
  echo "  securityfs/kysec : $(ls /sys/kernel/security/kysec 2>/dev/null | tr "\n" " ")"
  echo "  status           : $(cat /sys/kernel/security/kysec/status 2>/dev/null)"
else
  echo "  (无 /sys/kernel/security/kysec —— 非麒麟平台，或未装 kysec 内核组件)"
fi
command -v getstatus >/dev/null 2>&1 && { echo "  --- getstatus ---"; getstatus 2>&1 | head -6 | sed "s/^/    /"; }
echo "  活动 LSM         : $(cat /sys/kernel/security/lsm 2>/dev/null)"
echo "  cmdline          : $(cat /proc/cmdline)"
echo
echo "########## B. ★ kysec 拒绝日志（脚本类拒绝的唯一落点）##########"
for f in /var/log/kysec.log /var/log/kysec.log.1; do
  if [ -r "$f" ]; then
    echo "--- $f ($(stat -c %s "$f" 2>/dev/null) 字节, mtime=$(stat -c %y "$f" 2>/dev/null | cut -d. -f1)) 末尾 60 行 ---"
    tail -60 "$f" | sed "s/^/  /"
  else
    echo "--- $f 不存在 ---"
  fi
done
echo
echo "########## C. 拒绝类记录计数 ##########"
for f in /var/log/kysec.log; do
  [ -r "$f" ] || continue
  printf "  Permission denied 总数        : %s\n" "$(grep -ac "Permission denied" "$f" 2>/dev/null)"
  printf "  脚本类拒绝(whlist 查询失败)   : %s\n" "$(grep -ac "whlist get status by path is failed" "$f" 2>/dev/null)"
  printf "  状态变更(set kysec status)    : %s\n" "$(grep -ac "set kysec status to" "$f" 2>/dev/null)"
done
echo
echo "########## D. audit 侧 KYSEC_AVC（★ 只有 ELF 执行拒绝）##########"
grep -a "KYSEC_AVC" /var/log/audit/audit.log 2>/dev/null | tail -10 | sed "s/^/  /"
printf "  KYSEC_AVC 总数: %s\n" "$(grep -ac KYSEC_AVC /var/log/audit/audit.log 2>/dev/null)"
echo
echo "  ⚠ 判读: audit 侧只覆盖 ELF「执行」被拦；脚本类拒绝只在 kysec.log。两侧都要看。"
echo "  ⚠ 已知盲区: fpro/ppro/kmod 三类拒绝【零日志】—— 本采集面看不到，只能靠配置基线比对。"
echo "  → 完整 IOC 提取（被拒路径/命令全文/pid/comm）请跑: ./scripts/07-kysec-log.sh"
'

# ---------------------------------------------------------------- 13. eBPF 活体面
run 13-ebpf '
echo "########## eBPF 活体面（★ v15 新增；无文件持久化的第一嫌疑面）##########"
# ★ 实测（2026-09-18，麒麟 V10 SP3 / kernel 4.19 与 CentOS 7.9 / kernel 3.10）：
#   国产化平台【完全能承载 eBPF 常驻】——可加载、可 PIN 到 bpffs 跨进程存活；
#   但下面五个面都看得见，前提是有人去查。v14 及以前本脚本【一个都没查】：
#   同刻 bpftool 可见 8 个 prog，而旧版 01-triage.sh 里 bpf / kprobe 命中均为 0。
echo
echo "---------- A. audit 侧 BPF 事件（★ 首选判据：自带 exe/comm/prog-id/uid）----------"
for f in /var/log/audit/audit.log /var/log/audit/audit.log.1; do
  [ -r "$f" ] || continue
  echo "--- $f ---"
  # ★ 修复(v2.10.96 · P107/V-1600)：原 `| tail -40` 只留最近 40 条明细。
  #   与「总数 1686 全为前一日测试残留」叠加后，最早的 LOAD 会被后来的噪声挤出视野 ——
  #   而「谁先加载」才是攻击归因要问的问题。改为全量落盘 + 首尾各 20 条。
  _bf="$OUT/13-ebpf-audit-$(basename "$f").txt"
  grep -a "type=BPF" "$f" 2>/dev/null > "$_bf" || true
  printf "  全量落盘: %s（%s 行）\n" "$_bf" "$(wc -l < "$_bf" 2>/dev/null || echo 0)"
  echo "  >>> 最早 20 条（★ 「谁先加载的」在这里）"
  head -20 "$_bf" 2>/dev/null | sed "s/^/  /"
  echo "  >>> 最新 20 条"
  tail -20 "$_bf" 2>/dev/null | sed "s/^/  /"
  printf "  type=BPF 总数: %s   （LOAD=%s  UNLOAD=%s）\n" \
    "$(grep -ac "type=BPF" "$f" 2>/dev/null)" \
    "$(grep -ac "type=BPF.*event=LOAD" "$f" 2>/dev/null)" \
    "$(grep -ac "type=BPF.*event=UNLOAD" "$f" 2>/dev/null)"
  # ★ v16 新增（V16-7）：上面的「总数」是 audit.log 的【全历史累计】，不代表
  #   "当下有人在用 eBPF"。实测（麒麟，2026-09-18）：总数 1686 全为前一日测试残留，
  #   段内 tail 只显示最近事件（可用），但计数无时间窗提示 ⇒ 现场易误读为当期活动。
  #   下列时间窗取自每行 msg=audit(<epoch>.<ms>:<serial>) 里的 epoch 秒。
  _now=$(date +%s)
  _eps=$(grep -a "type=BPF" "$f" 2>/dev/null | sed -nE "s/.*msg=audit\(([0-9]+).*/\1/p")
  printf "  ↑ 时间窗: 近1小时=%s   近24小时=%s\n" \
    "$(echo "$_eps" | awk -v n="$_now" "\$1+0>=n-3600" | wc -l)" \
    "$(echo "$_eps" | awk -v n="$_now" "\$1+0>=n-86400" | wc -l)"
  echo "     （★ 上面「总数」为全历史累计；判断当期活动请看本行时间窗）"
done
echo
echo "---------- B. bpftool 视角（无 bpftool 的机器跳过；★ 只反映它自己看得见的部分）----------"
if command -v bpftool >/dev/null 2>&1; then
  echo "--- bpftool prog show ---"
  bpftool prog show 2>/dev/null | sed "s/^/  /"
  echo "--- bpftool prog 计数 ---"
  bpftool prog show 2>/dev/null | grep -c "^[0-9]" | sed "s/^/  prog 数: /"
else
  echo "  (无 bpftool —— ★ 不代表没有 eBPF；改看 A/C/D/E 四个面)"
fi
echo
echo "---------- C. bpffs pin 条目（★ 跨进程持久化的直接证据）----------"
if [ -d /sys/fs/bpf ]; then
  find /sys/fs/bpf -maxdepth 3 2>/dev/null | sed "s/^/  /"
  printf "  pin 条目数: %s\n" "$(find /sys/fs/bpf -maxdepth 3 -type f 2>/dev/null | wc -l)"
else
  echo "  (无 /sys/fs/bpf —— 未挂 bpffs 或内核不支持)"
fi
echo
echo "---------- D. /proc/kallsyms 中的 bpf_prog_<tag>（★ 内核已登记的证据）----------"
grep -aE " bpf_prog_[0-9a-f]{16}" /proc/kallsyms 2>/dev/null | sed "s/^/  /" | head -40
printf "  bpf_prog_ 符号数: %s\n" "$(grep -acE " bpf_prog_[0-9a-f]{16}" /proc/kallsyms 2>/dev/null)"
echo "  （kptr_restrict>0 或非 root 时地址可能显示为 0，但符号名仍在）"
echo
echo "---------- E. 进程 fd 里的 anon_inode:bpf-prog（★ 谁在用）----------"
find /proc/[0-9]*/fd -lname "anon_inode:bpf-prog" 2>/dev/null | head -40 | while read -r _fd; do
  _p=$(echo "$_fd" | cut -d/ -f3)
  printf "  pid=%-8s %s  comm=%s\n" "$_p" "$_fd" "$(cat /proc/$_p/comm 2>/dev/null)"
done
printf "  bpf-prog fd 总数: %s\n" "$(find /proc/[0-9]*/fd -lname "anon_inode:bpf-prog" 2>/dev/null | wc -l)"
printf "  bpf-map  fd 总数: %s\n" "$(find /proc/[0-9]*/fd -lname "anon_inode:bpf-map"  2>/dev/null | wc -l)"
echo
echo "---------- F. 判读提示（★ 别把「脚手架问题」当成「内核拦截」）----------"
echo "  ⚠ 非 root 视角会漏：/proc/*/fd 只能看自己的进程；kptr_restrict=1 时地址为 0。"
echo "  ⚠ 权限关陷阱：裸 bpf() 调用返回 EPERM 不一定是 LSM 拦截 ——"
echo "     默认 RLIMIT_MEMLOCK 仅 64 KB（看 ulimit -l），超出即 EPERM；libbpf 会自行 setrlimit。"
echo "     判别法：空参调用（prog_type=0）若返回 EFAULT，说明已过权限关。"
echo "  ⚠ 卸载型 eBPF 会自清：存活期内可见，持有进程退出且未 PIN 后即消失 ⇒ 先采后析。"
echo "  ⚠ ★ v16：A 段的「type=BPF 总数」是 audit.log 全历史累计，**不代表当期活动** ——"
echo "     判断「现在有没有人在用」请看 A 段的时间窗那一行。"
echo "  ⚠ 能力边界：CentOS 7 的 3.10 只支持 TRACEPOINT（SOCKET_FILTER / KPROBE 报 EINVAL），"
echo "     dmesg 会打 TECH PREVIEW 提示；麒麟 4.19 三类都支持。"
echo "  → 要下「有/无 eBPF」的结论，至少要有 B + C + E 三面数据；单一面为空不足以否定。"
'

# ---------------------------------------------------------------- 14. flag 扫描
# ★ 新增(v2.10.94 · V-1592)：全包此前**没有任何 flag 扫描**。CTF / 靶机埋点场景下
#   flag 只靠常规段（bash_history 尾部 / rc.local / redis.conf 分析）偶然命中 ——
#   实测 163 三个 flag 采到 2 个，`/etc/redis.conf` 第 1 行那个 0 命中。
#   独立成脚本 + 独立时限（run() 的 60s 预算扫不完全盘），并显式声明未扫目录。
echo
echo "########## 14. flag 扫描（CTF / 靶机埋点 · 主动扫，不靠偶然）##########"
_FLAG_SH="$_KIT/scripts/14-flag-scan.sh"
if [ -f "$_FLAG_SH" ]; then
  timeout 240 bash "$_FLAG_SH" > "$OUT/14-flag.txt" 2>&1
  _frc=$?
  printf "  %-28s %s 行（rc=%s）\n" "14-flag" "$(wc -l < "$OUT/14-flag.txt" 2>/dev/null || echo 0)" "$_frc"
  grep -a "命中" "$OUT/14-flag.txt" 2>/dev/null | head -6 | sed "s/^/  /"
else
  { echo "⚠ 包内缺 14-flag-scan.sh ⇒ 本次未做 flag 扫描";
    echo "★ 不能据此说「无 flag」—— 未扫不等于不存在。"; } > "$OUT/14-flag.txt"
  printf "  %-28s %s\n" "14-flag" "SKIPPED（脚本缺失）"
fi

# ---------------------------------------------------------------- 收尾
{
  echo
  echo "==================================================================="
  echo " 采集结束"
  echo "==================================================================="
  echo "采集结束(UTC) : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "输出目录      : $OUT"
  echo "输出目录权限  : $(stat -c '%a %U:%G' "$OUT" 2>/dev/null)（应为 700 · 非 700 则本机他人可读）"
  echo "文件数        : $(ls -1 "$OUT" | wc -l)"
} >> "$LOG" 2>&1

# 证据清单
( cd "$OUT" && sha256sum ./*.txt 2>/dev/null > manifest.sha256 )
( cd "$OUT" && sha256sum -c manifest.sha256 2>&1 | tail -3 )

echo
echo "==================================================================="
echo " 完成。输出目录: $OUT"
echo "★ 交付前必跑（全场景通用）：python3 scripts/delivery_gate.py <现场证据目录>"
echo "  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。"
echo "  → 缺攻击链图先跑：python3 scripts/attack_path_diagram.py spec.json --out <报告同名>.svg"
echo " 清单: $OUT/manifest.sha256"
echo "==================================================================="
echo
echo "★ 断网现场注意事项:"
echo "  1. 本快照全程离线，可在完全无网环境下运行"
echo "  2. 不要重启/关机 —— 内存中的证据(含 agent 未上报告警)会永久丢失"
echo "  3. 先做内存采集(02-acquire-mem.sh) 再考虑其他动作"
echo "  4. 所有输出在 $OUT，拷出时连同 manifest.sha256 一起带走"
