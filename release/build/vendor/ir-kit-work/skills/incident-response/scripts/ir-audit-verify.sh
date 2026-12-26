#!/bin/bash
# ir-audit-verify.sh — 验收：每条规则「该命中时命中、不该命中时静默」，并量噪声
# 只做**可逆**的触碰（touch / 建空文件 / /tmp 执行），不写 /etc/passwd 内容、不改主机名
set -u
KEY_LOG=/tmp/ir_audit_verify.log
: > "$KEY_LOG"

say() { echo "$@" | tee -a "$KEY_LOG"; }

say "=== 0. 前置 ==="
say "  规则数 = $(auditctl -l 2>/dev/null | wc -l)"
say "  auditd  = $(systemctl is-active auditd)"

# ---------- 1. 噪声基线：静默 30 秒 ----------
say "=== 1. 静默 30 秒的噪声 ==="
S0=$(auditctl -s 2>/dev/null | awk '/^pid/{print $2}')
N0=$(wc -l < /var/log/audit/audit.log 2>/dev/null || echo 0)
sleep 30
N1=$(wc -l < /var/log/audit/audit.log 2>/dev/null || echo 0)
say "  audit.log 行数 $N0 -> $N1（30 秒新增 $((N1-N0)) 行 ≈ $(( (N1-N0)/30 )) 行/秒）"

# ---------- 2. 触发 ----------
say "=== 2. 逐条触发（可逆）==="
T0=$(date -u +%s)

# 2.1 持久化：touch 敏感文件（只改属主属性，不改内容）
for f in /etc/passwd /etc/shadow /etc/crontab /etc/ld.so.conf /etc/ssh/sshd_config; do
  [ -e "$f" ] && touch "$f" && say "  touched $f"
done

# 2.2 systemd unit 落地（建空文件再删）
if touch /etc/systemd/system/irverify.service 2>/dev/null; then
  say "  created /etc/systemd/system/irverify.service"
  rm -f /etc/systemd/system/irverify.service
  say "  removed  /etc/systemd/system/irverify.service"
fi

# 2.3 ld.so.preload：只在不存在时建（空文件无害），验完删除
if [ ! -e /etc/ld.so.preload ]; then
  : > /etc/ld.so.preload && say "  created /etc/ld.so.preload (empty)"
  rm -f /etc/ld.so.preload && say "  removed /etc/ld.so.preload"
else
  say "  /etc/ld.so.preload 已存在，跳过（不动它）"
fi

# 2.4 临时目录执行（/tmp 脚本）
printf '#!/bin/sh\necho ir-verify\n' > /tmp/irverify.sh
chmod 755 /tmp/irverify.sh
/tmp/irverify.sh >/dev/null 2>&1
say "  executed /tmp/irverify.sh"
rm -f /tmp/irverify.sh

sleep 3
T1=$(date -u +%s)

# ---------- 3. 按 key 检索 ----------
say "=== 3. 按 key 检索（本次窗口）==="
for k in ir_exec ir_exec_tmp ir_persist ir_module ir_time ir_audit_tamper; do
  c=$(ausearch -k "$k" -ts "$(date -u -d @$T0 '+%m/%d/%Y %H:%M:%S')" 2>/dev/null | grep -c '^type=SYSCALL')
  say "  $(printf '%-16s' "$k") 命中 $c 条"
done

# ---------- 4. 关键字段可读性 ----------
say "=== 4. 抽一条 execve 看字段 ==="
ausearch -k ir_exec_tmp -ts "$(date -u -d @$T0 '+%m/%d/%Y %H:%M:%S')" 2>/dev/null | tail -30 | grep -E 'type=(SYSCALL|EXECVE|PROCTITLE)' | head -3 | cut -c1-200 | sed 's/^/  /'

say "=== 5. 噪声复查：触发完之后再静默 20 秒 ==="
M0=$(wc -l < /var/log/audit/audit.log 2>/dev/null || echo 0)
sleep 20
M1=$(wc -l < /var/log/audit/audit.log 2>/dev/null || echo 0)
say "  20 秒新增 $((M1-M0)) 行 ≈ $(( (M1-M0)/20 )) 行/秒"

say "=== 6. 结论占位 ==="
say "  规则总数=$(auditctl -l 2>/dev/null | wc -l) · 验收日志=$KEY_LOG"
