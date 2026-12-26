#!/bin/bash
# ============================================================
# ir_audit_dangling_check.sh
#   K8s apiserver 审计策略「悬空规则」只读核查
#   脚本版本：v1.31.86
#
# 用途：审计策略里引用的身份/命名空间若已不存在，规则**不会自动失效也不报错**
#       —— 它静默地「匹配不到任何东西」。本脚本判定：
#         ① 哪些规则是悬空的；
#         ② 悬空规则是否构成取证盲区；
#         ③ 审计里出现的相关命中，究竟是**谁**干的（★ 命中 ≠ 攻击）。
#
# ★ 本脚本自身踩过的坑（v1.31.62 首次实跑抓出并已修）：
#   A. `grep -c ... || echo 0` —— grep 无匹配时**自身已输出 0 且 rc=1**，
#      `||` 分支又补一个 0 ⇒ 得到 "0\n0" ⇒ `[ "$x" -gt 0 ]` 报
#      "integer expected"。★ 同 V-192：`||` 兜底会混合成功与失败两种输出。
#      正解：**不写 `||`**，只取 grep 自身输出，再单独容错。
#   B. `namespaces: ["x"]` 是**单行内联数组**，用跨行正则
#      `namespaces:\s*\[(.*?)\]`（带 DOTALL）**抓不到** ⇒ 会静默漏掉全部 ns。
#      正解：改用 `\[[^\]]*\]`（不跨行），或直接扫 `ir-` token。
#   C. 归因不能只「提示该看哪三个字段」，必须**真的解析出来**，
#      否则形同虚设（判据自身失效）。
#
# ★ 三条硬纪律：
#   1. 阳性对照必做 —— 先证明「判据能查到」，再解读「查到什么」；
#      阴性对照（不存在的身份）必须为 0，否则判据无效。
#   2. 只读 —— 全程不 create/update/delete，不改策略文件，不重启服务。
#   3. 报「有痕迹」前必须先归因 —— 看 user + verb + responseStatus.code
#      三者才能定性；★ 404 意味着「查空了」而非「操作成功」。
#
# 用法：
#   bash ir_audit_dangling_check.sh [POLICY_PATH] [AUDIT_DIR]
#   默认：/etc/kubernetes/audit-policy.yaml  /var/log/kubernetes/audit
# 退出码：0=通过  1=有 FAIL 项  2=判据无法工作
# ============================================================

POL="${1:-/etc/kubernetes/audit-policy.yaml}"
AUD="${2:-/var/log/kubernetes/audit}"
FAIL=0
NOTE=()

kv(){ printf '%s\n' "$*"; }
sec(){ printf '\n===== %s =====\n' "$*"; }
flag(){ FAIL=$((FAIL+1)); NOTE+=("$1"); }

# ---------- sudo 包装：非 root 时用管道喂密码 ----------
if [ "$(id -u)" = "0" ]; then
  SUDO(){ "$@"; }
else
  SUDO(){ sudo -S -p '' "$@" <<<"$K8SPW"; }
fi

kv "[脚本] ir_audit_dangling_check.sh v1.31.86"
kv "[目标] policy=$POL  audit=$AUD"
kv "[身份] uid=$(id -u)"

# ---------- 0. 硬门禁 ----------
sec "0. 前置门禁（★ 判据无法工作时必须明确报出，不得静默给结论）"
if SUDO test -r "$POL"; then
  kv "  [PASS] 策略文件可读: $POL"
else
  kv "  [FAIL] 策略文件不可读（须 root）: $POL"
  kv "  ★ 判据【无法工作】—— 不能据此说「没有悬空规则」"
  exit 2
fi
if SUDO test -d "$AUD"; then
  kv "  [PASS] 审计目录存在: $AUD"
else
  kv "  [FAIL] 审计目录不存在: $AUD"
  exit 2
fi

# ---------- 1. 解析策略（★ 优先用 python3；无则退回 grep） ----------
sec "1. 解析审计策略里引用的身份与命名空间"
HAVE_PY=no
if SUDO python3 -c 'import sys' 2>/dev/null; then HAVE_PY=yes; fi
kv "  远端 python3: $HAVE_PY"

TMPU=$(mktemp); TMPN=$(mktemp); PY1=$(mktemp /tmp/iradc_p1.XXXXXX.py)
if [ "$HAVE_PY" = yes ]; then
  # ★ 坑 D（v1.31.62 二次实跑抓出）：`SUDO python3 - <<HEREDOC` 会让
  #   sudo 的密码 stdin 与 heredoc 争用 —— Python 先读到密码行，
  #   报 `NameError: name 'admin' is not defined`。
  # 正解：**heredoc 只喂 cat 落脚本文件，python3 走文件参数**，永不共用 stdin。
  # ★ 坑 E（同轮抓出）：python3 以 root 运行，不能写 `mktemp` 建的
  #   root 属主临时文件（PermissionError）。正解：**输出走 stdout**，
  #   由调用方 shell 重定向落盘 —— Python 全程不碰临时文件。
  cat >"$PY1" <<'PYEOF'
import re, sys
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
# 去掉整行注释，避免把注释里提到的名字当规则
lines = [l for l in raw.split("\n") if not l.strip().startswith("#")]
s = "\n".join(lines)
us = sorted(set(re.findall(r"system:serviceaccount:[a-z0-9][a-z0-9._-]*:[a-z0-9][a-z0-9._-]*", s)))
nss = set()
for m in re.finditer(r"namespaces:\s*\[([^\]]*)\]", s):     # ★ 不跨行（内联数组）
    for t in re.findall(r"[a-z0-9][a-z0-9._-]*", m.group(1)):
        nss.add(t)
sys.stderr.write("parsed users=%d nss=%d\n" % (len(us), len(nss)))
print("\n".join(us))
print("---SPLIT---")
print("\n".join(sorted(nss)))
PYEOF
  SUDO python3 "$PY1" "$POL" >"$TMPU" 2>/dev/null
  USERS=$(sed -n '1,/^---SPLIT---$/p' "$TMPU" | grep '^system:serviceaccount:')
  NSS=$(sed -n '/^---SPLIT---$/,$p' "$TMPU" | sed '1d' | grep -v '^---')
  SUDO rm -f "$PY1" 2>/dev/null || rm -f "$PY1" 2>/dev/null
else
  # 无 python3 的降级路径（★ 必须承认精度下降）
  kv "  [WARN] 无 python3 ⇒ 退回 grep 解析（★ 精度下降：可能漏内联数组）"
  USERS=$(SUDO grep -o 'system:serviceaccount:[a-z0-9.-]*:[a-z0-9.-]*' "$POL" 2>/dev/null | sort -u)
  NSS=$(SUDO grep -o '"[a-z0-9][a-z0-9.-]*"' "$POL" 2>/dev/null | tr -d '"' | sort -u)
fi
rm -f "$TMPU" "$TMPN" 2>/dev/null

NU=$(printf '%s\n' "$USERS" | grep -c '^system:serviceaccount:')
NN=$(printf '%s\n' "$NSS" | grep -c .)
kv "  策略引用的 SA 身份      $NU 个"
kv "  策略引用的命名空间       $NN 个"
if [ "$NU" -eq 0 ] && [ "$NN" -eq 0 ]; then
  kv "  [FAIL] 一个身份/命名空间都没解析到 —— 解析判据本身失效"
  flag "策略解析失败"
  exit 2
fi

# ---------- 2. 悬空判定（★ SA 身份拆解用冒号，不是斜杠） ----------
sec "2. 悬空判定（对象不存在 ⇒ 规则静默失效，不报错）"
DANGLE_SA=0; DANGLE_NS=0
for u in $USERS; do
  ns=$(printf '%s' "$u" | cut -d: -f3)
  nm=$(printf '%s' "$u" | cut -d: -f4)
  [ -z "$ns" ] && continue
  [ -z "$nm" ] && continue
  if kubectl get sa -n "$ns" "$nm" >/dev/null 2>&1; then
    printf '  [ OK ] %-52s 对象存在\n' "$u"
  else
    printf '  [DANG] %-52s ★ 不存在 ⇒ 规则匹配不到任何请求\n' "$u"
    DANGLE_SA=$((DANGLE_SA+1))
  fi
done
for n in $NSS; do
  if kubectl get ns "$n" >/dev/null 2>&1; then
    printf '  [ OK ] %-52s 命名空间存在\n' "$n"
  else
    printf '  [DANG] %-52s ★ 不存在 ⇒ 规则匹配不到任何请求\n' "$n"
    DANGLE_NS=$((DANGLE_NS+1))
  fi
done
kv ""
kv "  悬空 SA 规则 = $DANGLE_SA   悬空 ns 规则 = $DANGLE_NS"

# ---------- 3. ★ 阳性/阴性对照 ----------
sec "3. ★ 判据自证（阳性对照必做，否则后续结论无效）"
CUR=$(SUDO sh -c "wc -l < '$AUD'/audit.log 2>/dev/null" 2>/dev/null)
CUR=$(printf '%s' "$CUR" | tr -cd '0-9')
[ -z "$CUR" ] && CUR=0
if [ "$CUR" -eq 0 ]; then
  kv "  [WARN] audit.log 为空或不可读 ⇒ 无法做判据自证（★ 别把「查不到」当「没有」）"
else
  kv "  audit.log 当前 $CUR 行"
  # ★ 坑 A 修法：不写 `|| echo 0`，只取 grep 自身输出，再单独容错
  HIT_POS=$(SUDO sh -c "grep -c 'system:serviceaccount:calico-system' '$AUD'/audit.log 2>/dev/null" 2>/dev/null)
  HIT_NEG=$(SUDO sh -c "grep -c 'ZZQQXX-NOT-EXIST' '$AUD'/audit.log 2>/dev/null" 2>/dev/null)
  HIT_POS=$(printf '%s' "$HIT_POS" | tr -cd '0-9'); [ -z "$HIT_POS" ] && HIT_POS=0
  HIT_NEG=$(printf '%s' "$HIT_NEG" | tr -cd '0-9'); [ -z "$HIT_NEG" ] && HIT_NEG=0
  kv "  阳性对照（calico-system，应 >0）= $HIT_POS"
  kv "  阴性对照（ZZQQXX-NOT-EXIST，应 =0）= $HIT_NEG"
  if [ "$HIT_POS" -gt 0 ] && [ "$HIT_NEG" -eq 0 ]; then
    kv "  [PASS] 判据有区分力 ⇒ 后续「零命中」可解读为「真的没有」"
  else
    kv "  [FAIL] ★ 判据无区分力 —— 不得据此下「无记录」结论"
    flag "判据自证失败"
  fi
fi

# ---------- 4. ★ 归因：命中到底是谁（★ 坑 C 修法：真解析，不只提示） ----------
sec "4. ★ 命中归因（命中 ≠ 攻击！必须看 user + verb + code）"
KEY=$(printf '%s\n' "$USERS" | grep '^system:serviceaccount:' | head -1 | tr -d '\r')
# ★ 修正（v1.31.62 六次实跑后）：优先归因**悬空身份**，那才是本脚本的目的。
#   原实现取「第一个身份」，实测拿到的是仍然存在的 calico SA，
#   导致真正该看的 4 个悬空身份反被跳过 —— 判据方向错了（纪律 13）。
#   若无悬空身份，才退回取第一个存在的身份做示范。
KEY=""
for u in $USERS; do
  ns=$(printf '%s' "$u" | cut -d: -f3); nm=$(printf '%s' "$u" | cut -d: -f4)
  [ -z "$ns" ] && continue; [ -z "$nm" ] && continue
  if ! kubectl get sa -n "$ns" "$nm" >/dev/null 2>&1; then KEY="$u"; break; fi
done
[ -z "$KEY" ] && KEY=$(printf '%s\n' "$USERS" | grep '^system:serviceaccount:' | head -1 | tr -d '\r')
kv "  归因目标：$KEY"
kv "  （★ 优先取悬空身份；若无可归因的悬空身份则取首个存在身份作示范）"
if [ "$HAVE_PY" = yes ] && SUDO test -r "$AUD/audit.log"; then
  PY2=$(mktemp /tmp/iradc_p2.XXXXXX.py)
  cat >"$PY2" <<'PYEOF'
import json, sys, collections
path, key = sys.argv[1], sys.argv[2].strip()
parts = key.split(":")
# 「system:serviceaccount:<ns>:<name>」切得 4 段 ⇒ ns=[2] name=[3]
# ★ 坑 G（v1.31.62 四次实跑抓出）：曾误用 [3]/[4] ⇒ IndexError。
if len(parts) < 4:
    print("  [FAIL] 身份字段不足，无法归因：%r" % key); sys.exit(3)
ns, name = parts[2], parts[3]
needle = "serviceaccounts/%s" % name
tot = 0; rows = []
with open(path, encoding="utf-8", errors="replace") as f:
    for ln in f:
        if needle not in ln:
            continue
        try:
            d = json.loads(ln)
        except Exception:
            continue
        tot += 1
        if len(rows) < 5:
            rows.append(d)
print("  目标身份 %s/%s  在 audit.log 中出现 %d 条" % (ns, name, tot))
if not rows:
    print("  ⇒ 零记录：该身份从未在当前日志中动作过")
    sys.exit(0)
print()
print("  ---- 逐条关键字段（★ 归因只看这几个）----")
print("  %-16s %-10s %-6s %-26s %s" % ("user.username", "verb", "code", "时间(UTC)", "objectRef"))
for d in rows:
    o = d.get("objectRef", {}) or {}
    print("  %-16s %-10s %-6s %-26s %s/%s" % (
        (d.get("user", {}) or {}).get("username", "?")[:16],
        d.get("verb", "?"),
        ((d.get("responseStatus") or {}).get("code")),
        (d.get("requestReceivedTimestamp") or "?")[:26],
        o.get("resource", "?"), o.get("name", "?")))
print()
users = collections.Counter((d.get("user", {}) or {}).get("username", "?") for d in rows)
verbs = collections.Counter(d.get("verb", "?") for d in rows)
codes = collections.Counter((d.get("responseStatus") or {}).get("code") for d in rows)
print("  ---- 归因四问（★ 结论由数据决定，不预设）----")
me = key
print("  ① 动手的是不是该身份本身？ %s" % dict(users))
if me in users:
    print("     ⇒ **是它自己**。身份已存在/曾存在且在动作 ⇒ 需进一步看 verb 判断性质")
else:
    print("     ⇒ 不是它自己 ⇒ 是**别人在查它**（排查 / 清理前确认 / 枚举）")
print("  ② 动作性质？ %s" % dict(verbs))
READV = {"get", "list", "watch"}
if set(verbs) <= READV:
    print("     ⇒ 全是只读动词 ⇒ 大概率是排查或清理前确认，**不是攻击**")
elif set(verbs) - READV:
    print("     ⇒ ★ 出现写动词 %s ⇒ 不能按「只读排查」结案，须逐条看是谁在做" %
          sorted(set(verbs) - READV))
print("  ③ 结果码？ %s" % dict(codes))
if 404 in codes:
    print("     ⇒ 含 404 ⇒ 对象已不存在 ⇒ 是「查空了」**不是**「操作成功」")
if any(c in codes for c in (200, 201)):
    print("     ⇒ 含 2xx ⇒ 请求确实成功 ⇒ 写操作若在此，须结合 ① 的 user 判断责任方")
print("  ④ 首条时间戳(UTC)：%s" % rows[0].get("requestReceivedTimestamp", ""))
print("     ⇒ ★ 必须与你自己排查的时间对照；吻合即是你自己留下的")
print("     ⇒ ★★ 若时间早于你的首次排查且身份陌生 ⇒ 才是需要深查的信号")
PYEOF
  SUDO python3 "$PY2" "$AUD/audit.log" "$KEY" 2>&1
  RC2=$?
  SUDO rm -f "$PY2" 2>/dev/null || rm -f "$PY2" 2>/dev/null
  # ★ 坑 F（v1.31.62 三次实跑抓出，★ 本条最严重）：归因段 Python 崩溃时
  #   脚本仍走到末尾报「全部 PASS」—— **缺陷被吞掉**，比直接崩溃更坏：
  #   使用者会以为归因已完成。正解：检查 python3 的退出码，非 0 即计 FAIL。
  if [ "$RC2" -ne 0 ]; then
    kv "  [FAIL] ★ 归因解析失败（python3 rc=$RC2）—— 本节判据【无法工作】"
    flag "归因段 python3 退出码非零（rc=$RC2）"
  fi
else
  kv "  [WARN] 无 python3 或 audit.log 不可读 ⇒ 本节判据【无法工作】"
  kv "  ★ 请用离线方式解析：wevtutil 类比不可用，此处请用 jq 或 python3 逐行解析"
  flag "归因判据无法工作"
fi

# ---------- 5. 悬空规则的真实风险 ----------
sec "5. 悬空规则的风险评级"
if [ "$DANGLE_SA" -eq 0 ] && [ "$DANGLE_NS" -eq 0 ]; then
  kv "  [ OK ] 无悬空规则"
else
  kv "  悬空规则本身**不造成漏记**（匹配不到 ⇒ 没有请求被它静音）。"
  kv "  ★ 真实风险是**同名复用**："
  kv "    ① 攻击者若能创建同名 ns/SA（克隆、备份还原、旧 SA 未清净），"
  kv "       该身份将**自动落入 level: None ⇒ 动作被完全静音**且无人察觉。"
  kv "    ② ns 规则同理：重建同名 ns 即继承该 ns 的审计档位。"
  kv "  ⇒ 悬空规则是**潜伏的取证盲区**，不是当下的记录缺失。"
  kv "  ⇒ 处置（★ 属变更动作，需授权）：删除不再需要的规则；"
  kv "     或把策略改为「显式列出要审计的对象」而非「按名字匹配可能复用的名字」。"
fi

# ---------- 6. 汇总 ----------
sec "6. 汇总"
kv "  悬空 SA 规则 = $DANGLE_SA"
kv "  悬空 ns 规则 = $DANGLE_NS"
kv "  FAIL 项       = $FAIL"
if [ ${#NOTE[@]} -gt 0 ]; then
  kv "  ★ FAIL 明细："
  for n in "${NOTE[@]}"; do kv "    - $n"; done
fi
kv ""
if [ "$FAIL" -gt 0 ]; then
  kv "结论：存在 FAIL 项（见上）"
  exit 1
fi
kv "结论：全部 PASS（悬空规则已枚举；若存在，风险为潜伏盲区而非记录缺失）"
exit 0
