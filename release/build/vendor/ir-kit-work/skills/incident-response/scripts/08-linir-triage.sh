#!/bin/bash
# ============================================================================
# 08-linir-triage.sh —— LinIR 三维状态快速分诊（ir-kit 第 0 层 · 纯只读）
#
# 定位：ir-kit 的「分钟级第一响应」入口。先用它拿到自动化的
#       三维状态（Runtime 运行态 / Retained 历史残留态 / Triggerable 可触发态）
#       + 加权证据评分 + 统一时间线，定位重点；
#       再用 01-triage.sh 做可解释的逐面取证，交叉印证。
#
# 设计原则：
#   1. 纯只读：不修改系统任何状态，只往 OUT 目录写
#   2. 断网可用：单二进制、零依赖，不调用目标机任何外部命令
#   3. ★ 二进制必须在【非 tmp 路径】：落 /tmp|/var/tmp|/dev/shm 时 LinIR 会把
#      【它自己】判为 exe_in_tmp 并叠加 combo，评分虚高（实测 99→79），
#      preflight 自检置信度也会从 high 掉到 medium
#   4. ★ 评分是「线索密度」不是「结论」——采信纪律见 README.txt 专节，务必先读
#
# 用法: sudo ./08-linir-triage.sh [输出目录]
#       默认输出 /var/tmp/ir-linir-<UTC时间戳>
# ============================================================================
set -o pipefail
export LC_ALL=C

_KIT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$_KIT/bin/linir"
OUT="${1:-/var/tmp/ir-linir-$(date -u +%Y%m%dT%H%M%SZ)}"

# LinIR v0.2.2 linux-amd64（基于上游 github.com/dogadmin/LinIR v0.2.0 本地修补，MIT）
#   v0.2.1 修补项（2026-09-15）：
#     ① SSH authorized_keys 后门：跨账户同指纹复用 → ssh_key_shared_across_accounts
#     ② profile 注入：命令位落 /tmp|/dev/shm|/var/tmp → tmp_exec_in_profile
#     ③ profile 混淆：base64 解码管道进 shell       → obfuscated_profile_cmd
#     ④ 可疑密钥注释(attacker/kali/backdoor…)      → suspicious_key_comment
#     ⑤ 密钥近期新增(7天窗口)                      → key_added_recently
#     ⑥ preflight: 符号链接 world-writable 误报修复（改看 os.Stat 目标）
#     ⑦ preflight: shell profile 覆盖扩展至 /home/* 用户家目录
#   v0.2.2 增量（同日）：
#     ⑧ 进程 cmdline 含 /dev/tcp|/dev/udp → reverse_shell_cmdline（25分 critical）
#        —— v11 实测只命中 suspicious_port(5分)，红色规则无对应
# 升级二进制时必须同步更新本值与 README.txt
EXPECT_SHA=0f8b793b8e261a1b25265f7f8da8ff1a58f5567e674fd1bf8c378eeef86a9410

echo "==================================================================="
echo " LinIR 三维状态快速分诊（只读）"
echo " KIT = $_KIT"
echo " OUT = $OUT"
echo " 时间 = $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "==================================================================="

# ── 0. 前置：二进制在位 + SHA256 自校验 ──────────────────────────────
if [ ! -f "$BIN" ]; then
  echo "✗ 找不到 $BIN —— 该文件是二进制工具，随本包分发（无法由脚本再生成）。"
  exit 1
fi
if [ ! -x "$BIN" ]; then
  echo "  bin/linir 无可执行位（NTFS 打包丢权），尝试恢复 ..."
  chmod 755 "$BIN" 2>/dev/null
  [ -x "$BIN" ] || { echo "✗ 仍不可执行，请人工 chmod 755 \"$BIN\""; exit 1; }
fi
GOT=$(sha256sum "$BIN" 2>/dev/null | awk '{print $1}')
if [ "$GOT" != "$EXPECT_SHA" ]; then
  echo "✗ bin/linir SHA256 不符！"
  echo "    期望: $EXPECT_SHA"
  echo "    实得: $GOT"
  echo "  工具可能被篡改或打包出错 —— 停止分诊，先核验来源。"
  exit 2
fi
echo "✓ bin/linir SHA256 校验通过"
echo

# ── 0.1 ★ 运行路径检查（防自我误报）────────────────────────────────
case "$_KIT" in
  /tmp/*|/var/tmp/*|/dev/shm/*)
    echo "⚠⚠ 工具包位于临时目录: $_KIT"
    echo "   LinIR 会把【自己的可执行文件】判为 exe_in_tmp，并可能叠加"
    echo "   combo_rootkit_plus_active_suspicious，让评分虚高（实测 99 → 79）。"
    echo "   请先把 ir-kit 部署到非临时路径（推荐 /opt/ir-kit），再运行本脚本："
    echo "     sudo cp -a \"$_KIT\" /opt/ir-kit && sudo /opt/ir-kit/scripts/08-linir-triage.sh"
    exit 3 ;;
esac

# ── 0.2 权限提示 ───────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
  echo "⚠ 非 root 运行 —— LinIR 可见性会显著受限："
  echo "   拿不到其他用户进程的 exe/fd/maps、部分 /proc/net/*、模块信息。"
  echo "   → 结果标为【受限采集】，只能当线索，不能作为结论。"
  echo "   建议改用: sudo $0 \"$OUT\""
  echo
fi

mkdir -p "$OUT" || exit 1
LOG="$OUT/08-linir.log"

# ── 1. 预检（主机可信度 / 容器检测 / shell profile 审计）────────────
#    ⚠ 已知显示缺陷：preflight 的 Host/Platform/Kernel 恒为空
#      （源码 output/text.go 读的字段要到 collect 阶段才填充），与权限无关，
#      不要据此判「采集失败」。
{
  echo "########## 1. preflight 预检 ##########"
  "$BIN" preflight 2>&1
} | tee "$LOG"
echo

# ── 2. 三维采集 + 统一时间线 ──────────────────────────────────────
{
  echo "########## 2. collect --timeline（三维状态 + 统一时间线）##########"
  "$BIN" collect --output-dir "$OUT" --timeline --format both 2>&1
} | tee -a "$LOG"
echo

# ── 3. 摘要（只用 grep/sed 提取，不依赖目标机 python）──────────────
AN=$(ls -1 "$OUT"/linir-analysis-*.json 2>/dev/null | head -1)
# ★ 修正（v12）：第 3 节原实现只 echo 到 stdout、【不写日志】——实测 08 跑完后
#   $OUT/08-linir.log 仅 ~1.3KB，分诊摘要整段丢失（第 1/2 节有 tee，第 3 节没有）。
#   现与 1/2 节一致 tee -a 进 LOG。
{
echo "########## 3. 分诊摘要 ##########"
if [ -n "$AN" ]; then
  # ★ 取值修正（v12）：原实现是
  #     CNF=$(grep -o '"confidence"...' "$AN" | head -1 ...)
  #   取的是整个文件里【第一个】confidence —— 实测命中的是 runtime.processes[0]
  #   的【进程级】字段("high")，与"采集置信度"不是同一个概念，显示对纯属巧合
  #   （只要首个进程 confidence 变成 low，摘要就会跟着错）。
  #   现按 JSON 缩进精确定位两个不同层级的字段：
  #     采集置信度 = 顶层 confidence.overall   （缩进 2 的对象 → 内层 4）
  #     结论置信度 = runtime.score.confidence （缩进 4 的对象 → 内层 6）
  #   并给出 confidence_factors，用于解释结论置信度为何被下调。
  SCORE_BLOCK=$(sed -n '/^    "score": {/,/^    }/p' "$AN")
  TOT=$(printf '%s\n' "$SCORE_BLOCK" | sed -n 's/^      "total": *\([0-9]\+\),*$/\1/p' | head -1)
  SEV=$(printf '%s\n' "$SCORE_BLOCK" | sed -n 's/^      "severity": *"\([a-z]\+\)",*$/\1/p' | head -1)
  CNF_SCORE=$(printf '%s\n' "$SCORE_BLOCK" | sed -n 's/^      "confidence": *"\([a-z]\+\)",*$/\1/p' | head -1)
  # confidence_factors 是【多行数组】，不能按单行 grep —— 用缩进范围取整段再压平
  CF=$(sed -n '/^      "confidence_factors": \[/,/^      \]/p' "$AN" \
        | tr '\n' ' ' \
        | sed -e 's/^[^[]*\[//' -e 's/\][^]]*$//' -e 's/"//g' \
              -e 's/,[[:space:]]*/, /g' -e 's/[[:space:]]\{1,\}/ /g' \
              -e 's/^[, ]*//' -e 's/[, ]*$//')
  CNF_OVERALL=$(sed -n '/^  "confidence": {/,/^  }/p' "$AN" | sed -n 's/^    "overall": *"\([a-z]\+\)",*$/\1/p' | head -1)
  NEV=$(grep -o '"rule"[[:space:]]*:' "$AN" | wc -l | tr -d ' ')
  # ★ 新增（v12）：preflight 明细必须从 JSON 取 —— 实测 `linir preflight` 的【文本】
  #   渲染只打印 Self-Check Confidence / Host Trust Level 两行，
  #   shell_profile_anomaly 与 visibility_risk 【完全不显示】（v0.2.1 实测）。
  #   若不在这里补，08 日志第 1 节看不到 profile 注入等关键线索。
  PF_BLOCK=$(sed -n '/^    "preflight": {/,/^    },/p' "$AN")
  HTL=$(printf '%s\n' "$PF_BLOCK" | sed -n 's/^      "host_trust_level": *"\([a-z]\+\)",*$/\1/p' | head -1)
  SPA=$(printf '%s\n' "$PF_BLOCK" \
        | sed -n '/^      "shell_profile_anomaly": \[/,/^      \],\?$/p' \
        | sed -n 's/^        "\(.*\)",\?$/\1/p')
  VSR=$(printf '%s\n' "$PF_BLOCK" \
        | sed -n '/^      "visibility_risk": \[/,/^      \],\?$/p' \
        | sed -n 's/^        "\(.*\)",\?$/\1/p')
  echo "  风险评分 total    : ${TOT:-?}"
  echo "  严重度 severity   : ${SEV:-?}"
  echo "  采集置信度 overall: ${CNF_OVERALL:-?}   ← 顶层 confidence.overall（数据采集可靠性）"
  echo "  结论置信度 score  : ${CNF_SCORE:-?}   ← runtime.score.confidence（评分结论可靠性）"
  [ -n "$CF" ] && echo "    结论下调因子    : $CF"
  echo "  证据条目(rule)    : ${NEV:-?}"
  echo "  主机可信度 host_trust: ${HTL:-?}   ← runtime.preflight.host_trust_level"
  if [ -n "$SPA" ]; then
    echo "  ⚠ shell profile 异常: $(printf '%s\n' "$SPA" | grep -c . ) 条"
    printf '%s\n' "$SPA" | sed 's/^/      - /'
  else
    echo "  shell profile 异常 : 无"
  fi
  if [ -n "$VSR" ]; then
    echo "  ⚠ 可见性风险        : $(printf '%s\n' "$VSR" | grep -c . ) 条（关键命令可被篡改或无 root 权）"
    printf '%s\n' "$VSR" | sed 's/^/      - /'
  else
    echo "  可见性风险        : 无"
  fi
  echo "  分析文件          : $(basename "$AN")"
else
  echo "  ⚠ 未找到 linir-analysis-*.json —— 采集可能未完成，请查日志: $LOG"
fi
} | tee -a "$LOG"

# ── 4. 证据清单 ───────────────────────────────────────────────────
( cd "$OUT" && sha256sum ./* 2>/dev/null > manifest.sha256 )
echo "==================================================================="
echo " 完成。输出目录: $OUT"
echo " 清单: $OUT/manifest.sha256"
echo "==================================================================="
echo
echo "★ 采信纪律（不读这几条会误判）:"
echo "  1) 分数 = 加性累加 + 100 封顶，无归一化 —— 超 100 时去找「哪条是实锤」，别看总分。"
echo "  2) 同一事实被三态各记一次账（实测一条失效 cron 贡献 +48）→ 先合并成一条事实再判。"
echo "  3) 两个置信度别混：采集置信度(顶层 confidence.overall) 只说明数据采得全不全；"
echo "     结论置信度(runtime.score.confidence) 才是评分本身有多可信，且会被"
echo "     confidence_factors(rootkit_suspected / host_trust_low) 下调 —— 两者都要看。"
echo "  4) rootkit_suspected 是纯数量阈值，实测 100% 由发行版打包基线驱动 →【一律不采信】，"
echo "     转 02-acquire-mem.sh + 03-analyze-mem.sh 做离线内存取证。"
echo "  5) YARA 默认【未加载规则】—— Hits: 0 是「没规则可打」，不是「系统干净」。"
echo "  6) 先排除自我污染：sshd 自身会话(persistent_networked)、二进制落 tmp；"
echo "     你本人留在 /tmp 的运维脚本属基线，读文件头确权，别当后门。"
echo "  7) 内核级威胁（自摘链 LKM 等）LinIR 原理性失效（双源同时消失 → 零 mismatch），"
echo "     必须转内存取证。"
echo "  8) preflight 的【文本输出只印两行】(Self-Check Confidence / Host Trust Level)，"
echo "     shell_profile_anomaly、visibility_risk 等明细【只在 JSON 里】——"
echo "     本脚本已从 JSON 补进上面的摘要，别因为文本没显示就以为没检出。"
echo "  完整清单见 README.txt「LinIR 采信纪律」；方法论见技能 linux-ir-triage。"
echo
echo "★ 下一步：跑 01-triage.sh 做可解释的逐面取证，与 LinIR 的线索交叉印证。"
echo "★ 交付前必跑（全场景通用）：python3 scripts/delivery_gate.py <现场证据目录>"
echo "  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。"
echo "  → 缺攻击链图先跑：python3 scripts/attack_path_diagram.py spec.json --out <报告同名>.svg"
