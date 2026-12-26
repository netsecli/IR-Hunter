#!/bin/bash
# ============================================================================
# 06-kysec-trust.sh —— 麒麟 kysec 平台下的 ir-kit 标签化部署 + 完整性基线
#
# 【为什么需要这个脚本】
#   银河麒麟 V10 SP3 的 kysec「执行管控」(exectl) 在 enforcing 下，
#   未打标签的 ELF / 脚本 / 共享库会被直接拒绝执行，表现为 rc=126
#   （"权限不够" 或 "解释器错误: 权限不够"）—— 连 root 也不例外。
#   实测：avml、vol、便携 python 运行时全部被挡住，
#   即 ir-kit 在 kysec 机器上"开箱不可用"。
#
# 【本脚本做三件事】
#   1. 给 kit 内所有需要执行的文件打 trusted 标签
#        - bin/ 下所有带可执行位的文件（avml / busybox / vol ...）
#        - py-runtime/ 整棵树（便携 python 解释器 + 全部 .so，必须递归）
#   2. 生成【完整性基线】：记录每个被信任文件的 sha256 + size + mtime + 标签值
#   3. --verify 复核 / --revert 撤销
#
# 【★ 为什么必须配"基线"】
#   给文件打 trusted 等于开了个"免检区"：攻击者若能改写其中文件，
#   改完仍被 kysec 信任。所以"打标签"必须与"基线校验"绑定 ——
#   每次使用前 --verify 一遍，哈希一变就说明免检区被掉包了。
#
# 【★ enforcing 下的自举问题】
#   本脚本自身也是未打标签的脚本，enforcing 下 `./06-...` 会被拒执行。
#   正确姿势是用已可信的 bash 显式解释执行：
#       bash ./06-kysec-trust.sh --apply
#
# 用法:
#   bash ./06-kysec-trust.sh --dry-run   # 只列出将被打标签的文件（默认）
#   bash ./06-kysec-trust.sh --apply     # 打标签 + 生成基线
#   bash ./06-kysec-trust.sh --verify    # 复核（文件哈希 + 标签状态）
#   bash ./06-kysec-trust.sh --revert    # 清除标签（重置为 unknown）
#   bash ./06-kysec-trust.sh --list      # 列出当前标签状态
#
# 环境变量:
#   BASELINE  基线文件路径
#             （默认 /var/tmp/ir-kysec-baseline-<hostname>.tsv）
# ============================================================================
set -o pipefail
export LC_ALL=C

_KIT="$(cd "$(dirname "$0")/.." && pwd)"
BASELINE="${BASELINE:-/var/tmp/ir-kysec-baseline-$(hostname 2>/dev/null || echo host).tsv}"
TRUST_VALUE="trusted"

KYSEC_SET="$(command -v kysec_set 2>/dev/null || echo /usr/sbin/kysec_set)"
GETFATTR="$(command -v getfattr 2>/dev/null || echo /usr/bin/getfattr)"

MODE="${1:---dry-run}"

ok()   { printf '  [\033[32m OK \033[0m] %s\n' "$1"; }
bad()  { printf '  [\033[31mFAIL\033[0m] %s\n' "$1"; }
warn() { printf '  [\033[33mWARN\033[0m] %s\n' "$1"; }
info() { printf '  %s\n' "$1"; }

echo "==================================================================="
echo " kysec 标签化部署 / 完整性基线  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo " KIT      = $_KIT"
echo " BASELINE = $BASELINE"
echo " MODE     = $MODE"
echo "==================================================================="
echo

# ---------------------------------------------------------------- 工具函数
get_label() {
  local out
  out="$("$GETFATTR" -m - --absolute-names -d "$1" 2>/dev/null)" || out=""
  if [ -z "$out" ]; then
    # 兼容不认 --absolute-names 的旧版 getfattr
    out="$("$GETFATTR" -m - -d "$1" 2>/dev/null)"
  fi
  printf '%s' "$out" | sed -n 's/.*security\.kysec="\([^"]*\)".*/\1/p'
}

file_sha256() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }

# 收集需要打标签的目标：
#   bin/ 下带可执行位的文件 + py-runtime/ 整棵树
collect_targets() {
  find "$_KIT/bin" -type f -perm -u+x 2>/dev/null | LC_ALL=C sort
  if [ -d "$_KIT/py-runtime" ]; then
    find "$_KIT/py-runtime" -type f 2>/dev/null | LC_ALL=C sort
  fi
  # ★ py/ 下的原生扩展（如 yara 的 .so + 随包 libcrypto）：
  #   kysec 对未标签的共享库同样会拒绝映射。只打 bin/ 与 py-runtime/ 会漏掉它们
  #   → 运行时 import 失败而 kysec.log/audit.log 都不一定留痕，是很隐蔽的坑。
  #   用 *.so 与 *.so.* 覆盖两种命名（yara.cpython-312-…so、libcrypto-…so.1.1）。
  if [ -d "$_KIT/py" ]; then
    find "$_KIT/py" -type f \( -name '*.so' -o -name '*.so.*' \) 2>/dev/null | LC_ALL=C sort
  fi
}

# ---------------------------------------------------------------- 前置检查
[ "$(id -u)" -eq 0 ] || { bad "需 root 运行（写 security.kysec xattr 需要特权）"; exit 1; }
if [ ! -x "$KYSEC_SET" ]; then
  bad "找不到 kysec_set（$KYSEC_SET）—— 非麒麟平台或未安装 kysec-utils"
  echo "     本脚本仅用于麒麟 kysec 平台；其他平台无需打标签。"
  exit 1
fi
[ -x "$GETFATTR" ] || { bad "找不到 getfattr"; exit 1; }

KYSEC_STATUS="$(/usr/sbin/getstatus 2>/dev/null | awk -F': *' '/[Kk]y[Ss]ec status/{print $2; exit}')"
[ -z "$KYSEC_STATUS" ] && KYSEC_STATUS="unknown"
echo "── kysec 当前状态 ──"
info "getstatus: $KYSEC_STATUS"
case "$KYSEC_STATUS" in
  enforcing)  ok "kysec enforcing —— 标签直接决定能否执行" ;;
  permissive) warn "kysec permissive —— 拒绝只告警不阻断" ;;
  disable|disabled) warn "kysec 未激活 —— 标签会被写入，但当前不参与拦截" ;;
  *)          warn "状态未知: $KYSEC_STATUS" ;;
esac

TARGETS="$(collect_targets)"
N_TARGETS="$(printf '%s\n' "$TARGETS" | grep -c .)"

echo
echo "── 待处理文件 ──"
info "bin/ 可执行 + py-runtime 全树 + py/ 原生扩展（*.so / *.so.*）：共 $N_TARGETS 个文件"
if [ "$N_TARGETS" -eq 0 ]; then
  bad "未找到任何目标文件（kit 结构异常？）"
  exit 1
fi
echo

# ---------------------------------------------------------------- 模式分派
case "$MODE" in
  # ------------------------------------------------------------ DRY-RUN
  --dry-run)
    echo "── DRY-RUN：以下文件的标签现状 ──"
    while IFS= read -r f; do
      [ -z "$f" ] && continue
      lbl="$(get_label "$f")"
      [ -z "$lbl" ] && lbl="(无 xattr)"
      printf '  %-18s %s\n' "$lbl" "${f#"$_KIT"/}"
    done <<< "$TARGETS"
    echo
    info "未做任何修改。要执行请用 --apply"
    ;;

  # ------------------------------------------------------------ LIST
  --list)
    T=0; U=0
    echo "── 当前标签状态 ──"
    while IFS= read -r f; do
      [ -z "$f" ] && continue
      lbl="$(get_label "$f")"
      [ -z "$lbl" ] && lbl="(无 xattr)"
      case "$lbl" in
        *":$TRUST_VALUE") T=$((T+1)) ;;
        *) U=$((U+1)) ;;
      esac
      printf '  %-18s %s\n' "$lbl" "${f#"$_KIT"/}"
    done <<< "$TARGETS"
    echo
    info "已是 $TRUST_VALUE: $T 个   非 $TRUST_VALUE: $U 个"
    ;;

  # ------------------------------------------------------------ APPLY
  --apply)
    echo "── 步骤 1/3：打 $TRUST_VALUE 标签 ──"
    n=0
    while IFS= read -r f; do
      [ -z "$f" ] && continue
      if "$KYSEC_SET" exectl -v "$TRUST_VALUE" -f "$f" >/dev/null 2>&1; then
        n=$((n+1))
      else
        bad "打标签失败: ${f#"$_KIT"/}"
      fi
    done < <(find "$_KIT/bin" -type f -perm -u+x 2>/dev/null | LC_ALL=C sort)
    ok "bin/ 下 $n 个可执行文件已标记 $TRUST_VALUE"

    if [ -d "$_KIT/py-runtime" ]; then
      # py-runtime 文件数上千，递归打（-R）比逐文件快两个数量级
      if "$KYSEC_SET" exectl -R -v "$TRUST_VALUE" -f "$_KIT/py-runtime" >/dev/null 2>&1; then
        ok "py-runtime/ 全树已递归标记 $TRUST_VALUE"
      else
        warn "py-runtime 递归打标签失败，回退逐文件模式（较慢）"
        n=0
        while IFS= read -r f; do
          [ -z "$f" ] && continue
          "$KYSEC_SET" exectl -v "$TRUST_VALUE" -f "$f" >/dev/null 2>&1 && n=$((n+1))
        done < <(find "$_KIT/py-runtime" -type f 2>/dev/null)
        ok "py-runtime/ 逐文件标记 $n 个"
      fi
    fi

    echo
    echo "── 步骤 2/3：生成完整性基线 ──"
    {
      echo "# ir-kit kysec trust baseline"
      echo "# kit=$_KIT"
      echo "# host=$(hostname 2>/dev/null)  generated=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      echo "# kysec_status=$KYSEC_STATUS  trust_value=$TRUST_VALUE"
      if [ -f "$_KIT/MANIFEST.sha256" ]; then
        echo "# kit_manifest_sha256=$(file_sha256 "$_KIT/MANIFEST.sha256")"
      fi
      echo "# columns: sha256 <TAB> size <TAB> mtime_epoch <TAB> kysec_label <TAB> path"
      while IFS= read -r f; do
        [ -z "$f" ] && continue
        printf '%s\t%s\t%s\t%s\t%s\n' \
          "$(file_sha256 "$f")" \
          "$(stat -c %s "$f" 2>/dev/null)" \
          "$(stat -c %Y "$f" 2>/dev/null)" \
          "$(get_label "$f")" \
          "$f"
      done <<< "$TARGETS"
    } > "$BASELINE"
    chmod 600 "$BASELINE"
    ok "基线已写入: $BASELINE（$(grep -vc '^#' "$BASELINE") 条记录）"

    echo
    echo "── 步骤 3/3：抽样验证 ──"
    v=0; f=0
    while IFS= read -r x; do
      [ -z "$x" ] && continue
      case "$(get_label "$x")" in
        *":$TRUST_VALUE") v=$((v+1)) ;;
        *) f=$((f+1)); bad "标签未生效: ${x#"$_KIT"/}" ;;
      esac
    done <<< "$TARGETS"
    ok "标签生效 $v 个；未生效 $f 个"
    echo
    warn "★ 基线要另存一份到 kit 之外（如取证 U 盘只读区）——"
    echo "     否则攻击者改文件的同时也能改基线，校验就失去意义。"
    echo
    info "下一步：bash ./00-kit-verify.sh && bash ./06-kysec-trust.sh --verify"
    [ "$f" -eq 0 ] || exit 1
    ;;

  # ------------------------------------------------------------ VERIFY
  --verify)
    if [ ! -f "$BASELINE" ]; then
      bad "基线不存在: $BASELINE（先跑 --apply 生成）"
      exit 1
    fi
    SKIP_HEADER="# columns:"
    OKN=0; CHANGED=0; MISSING=0; UNLABELED=0
    echo "── 复核：文件哈希 + 标签状态 ──"
    while IFS=$'\t' read -r h sz mt lbl path; do
      case "$path" in ''|'#'*) continue ;; esac
      if [ ! -e "$path" ]; then
        bad "缺失: $path"
        MISSING=$((MISSING+1)); continue
      fi
      ch="$(file_sha256 "$path")"
      cl="$(get_label "$path")"
      if [ "$ch" != "$h" ]; then
        bad "哈希变化（★ 免检区可能被掉包）: $path"
        CHANGED=$((CHANGED+1)); continue
      fi
      case "$cl" in
        *":$TRUST_VALUE") OKN=$((OKN+1)) ;;
        *) warn "标签异常（当前 '$cl'，基线 '$lbl'）: $path"
           UNLABELED=$((UNLABELED+1)) ;;
      esac
    done < <(grep -v '^#' "$BASELINE")
    echo
    printf '  一致 %d / 哈希变化 %d / 缺失 %d / 标签异常 %d\n' \
      "$OKN" "$CHANGED" "$MISSING" "$UNLABELED"
    if [ $((CHANGED+MISSING+UNLABELED)) -eq 0 ]; then
      ok "基线复核通过 —— kit 完整且标签在位"
      exit 0
    fi
    bad "基线复核失败 —— 不要用这份 kit 做取证（结论会不可信）"
    exit 1
    ;;

  # ------------------------------------------------------------ REVERT
  --revert)
    echo "── 清除标签（重置为 unknown）──"
    if [ -d "$_KIT/py-runtime" ]; then
      if "$KYSEC_SET" exectl -R -c -f "$_KIT/py-runtime" >/dev/null 2>&1; then
        ok "py-runtime/ 全树标签已清除"
      else
        warn "py-runtime 递归清除失败，尝试逐文件"
        while IFS= read -r x; do
          [ -z "$x" ] && continue
          "$KYSEC_SET" exectl -c -f "$x" >/dev/null 2>&1
        done < <(find "$_KIT/py-runtime" -type f 2>/dev/null)
        ok "py-runtime/ 逐文件清除完成"
      fi
    fi
    while IFS= read -r x; do
      [ -z "$x" ] && continue
      "$KYSEC_SET" exectl -c -f "$x" >/dev/null 2>&1
    done < <(find "$_KIT/bin" -type f -perm -u+x 2>/dev/null)
    ok "bin/ 下可执行文件标签已清除"
    echo
    info "注：kysec 的 -c 是把标签重置为 none:none:unknown，不是删除 xattr 属性"
    ;;

  # ------------------------------------------------------------ OTHER
  *)
    bad "未知模式: $MODE"
    echo "  可用: --dry-run | --apply | --verify | --revert | --list"
    exit 2
    ;;
esac
