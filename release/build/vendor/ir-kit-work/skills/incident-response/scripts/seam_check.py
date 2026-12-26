# -*- coding: utf-8 -*-
"""seam_check.py -- 文档结构自检：把「改完回读接缝」从约定变成可执行的检查。

■ 为什么要有它（2026-10-25/26 两天内的实测，共 6 次同类损坏）
  ① **替换/插入吞掉相邻章节**：给 `ir-program-and-reporting.md` 插 §16 时，
     锚点选成上一段的结尾，结果把 `## 判据接线：处置项的可验证形态` **整章标题吞掉**；
     另一次把 V-772~775 插到了 V-771 之前（锚点其实是 V-770 的结尾）。
  ② **表格中间多一个空行 ⇒ Markdown 把表劈成两张**：A 表在 A283/A284 与 A285/A286 两处各发生一次，
     加上 A287/A288 一次 —— **同一个坑三次**。
  ③ **行尾混用**：CRLF 文件里插入 LF 行，`git diff` 整文件变色。
  ⇒ 前两条我在记忆里写过「改完必读接缝」，**照样复发** —— 约定不进脚本就等于没有。
  ④ **同一个块被写两遍**（2026-10-31 · v2.9.118 实测）：`field-verified-baseline.md` 里
     那段「计数订正」块（9 行）**逐字重复了两次**，中间只隔一个空行 —— 起因是补丁脚本
     「先失败再重跑」，而它判「已应用」的条件是**新文本存在**，重跑时旧文本也在 ⇒ 又插一遍。
     **87 项门禁无一发现**，因为没有任何一项在比「相邻两个块是不是一样」。

■ 用法
  python scripts/seam_check.py --file  <path>          单文件结构体检
  python scripts/seam_check.py --diff  <旧> <新>       结构差分：谁被吞了、接缝长什么样
  python scripts/seam_check.py --scan  <dir>           递归体检（打包门禁 H-22 用）
  python scripts/seam_check.py --selftest              自证：五类坏样本必须被抓、好样本必须放行

■ 退出码
  0 干净 · 2 有结构错误 · 3 差分发现「章节被吞」· 4 自证失败 · 5 参数错误
"""
from __future__ import print_function

# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import difflib
import io
import os
import re
import sys

TEXT_EXT = (".md", ".tsv", ".txt")
SKIP_DIRS = ("__pycache__", ".git", "node_modules", "_release", "_staging",
             "memory", "_toolkit-work", "venv", ".venv")

ROW = re.compile(r"^\s*\|")
# ★ `(?![\d.])` 是必须的：包里有 `### V-372.0` / `### V-372.1` 这种**子编号**，
#   用 `\b` 会把它们全算成 V-372 ⇒ 误报「重复编号」（首跑实测 4 个文件被误判）。
VHEAD = re.compile(r"^### V-(\d+)(?![\d.])")
HEAD = re.compile(r"^(#{1,6})\s")
FENCE = re.compile(r"^\s*```")


def read(path):
    with io.open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
        return f.read()


def split_lines(text):
    """按 \n 切，但保留每行有没有 \r（用于行尾检查）。"""
    return text.split("\n")


def _eol_stats(text):
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    return crlf, lf


def check_text(text, name="<text>"):
    """返回 (problems, stats)。problems 元素：(级别, 代码, 行号, 说明)。"""
    probs = []
    lines = split_lines(text)

    # ① 行尾混用
    crlf, lf = _eol_stats(text)
    if crlf and lf:
        probs.append(("ERROR", "EOL_MIX", 0,
                      "行尾混用：CRLF %d 行 / 纯 LF %d 行（插入时用了另一种行尾）" % (crlf, lf)))

    # ② 表内空行（= 断表）：上一行与下一行都是表格行，中间却空着
    in_fence = False
    for i, ln in enumerate(lines):
        if FENCE.match(ln):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if ln.strip():
            continue
        prev_i, next_i = i - 1, i + 1
        if prev_i < 0 or next_i >= len(lines):
            continue
        prev_ln, next_ln = lines[prev_i], lines[next_i]
        # 跳过连续空行：向上找最近的非空行
        while prev_i >= 0 and not lines[prev_i].strip():
            prev_i -= 1
        if prev_i < 0:
            continue
        prev_ln = lines[prev_i]
        # ★ 空行后如果紧跟的是**新表的表头**（再下一行是 `|---|` 分隔行），那就不算断表 ——
        #   包里大量「两张表连着写」的排版，首跑把 FV 与 k8s 各一处误判成断表。
        is_new_table = (next_i + 1 < len(lines)
                        and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[next_i + 1]))
        if ROW.match(prev_ln) and ROW.match(next_ln) and not is_new_table:
            probs.append(("ERROR", "TABLE_GAP", i + 1,
                          "表内空行 ⇒ 表被劈成两张（上一行 %d 是表格行，下一行也是，且不是新表的表头）"
                          % (prev_i + 1)))

    # ②bis 表内夹「非空非表格行」= 表被一段正文劈开（v2.9.186 · H-27）
    #   由来：2026-11-04 体检发现 SKILL.md 第 217 行是 1501 字符的 KYSEC 段落，
    #   把 windows-eventlog-forensics.md 那一行劈成两半，资源索引表 106 项只渲染出 7 项。
    #   ② 只认空行（遇到非空行直接 continue），③ 只把次生症状报成 WARN ⇒ 当时 rc=0，H-22c PASS。
    #   ★ 收紧：必须「前一行是表格行」且「后一行也是表格行」；
    #     且后一行不是**新表的表头**（下一行是 |---| 分隔行）—— 两张表连写中间加说明是合法排版。
    in_fence = False
    for i, ln in enumerate(lines):
        if FENCE.match(ln):
            in_fence = not in_fence
            continue
        if in_fence or not ln.strip() or ROW.match(ln):
            continue
        p, q = i - 1, i + 1
        while p >= 0 and not lines[p].strip():
            p -= 1
        while q < len(lines) and not lines[q].strip():
            q += 1
        if p < 0 or q >= len(lines):
            continue
        if not (ROW.match(lines[p]) and ROW.match(lines[q])):
            continue
        is_new_table = (q + 1 < len(lines)
                        and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[q + 1]))
        if not is_new_table:
            probs.append(("ERROR", "TABLE_INTRUDER", i + 1,
                          "表内夹非空非表格行 ⇒ 表格被劈成两块"
                          "（第 %d 行与第 %d 行都是表格行，中间这段无处安放）" % (p + 1, q + 1)))

    # ③ 同表各行列数不一致（以**分隔行** `|---|` 为基准；只数**反引号外**的竖线）
    #   ★ 三个必踩的坑，按实测排除：
    #     ① **代码块里的竖线**（命令输出 / ascii 表）—— 跳过 fenced block；
    #     ② **代码跨度里的竖线**（``a|b``）—— 不算分隔符，否则整篇索引表全报；
    #     ③ 用「第一行」当基准是错的 —— 表头若被截断，后面每一行都会被判不一致。
    def _cells(line):
        body = line.strip()
        if body.startswith("|"):
            body = body[1:]
        if body.endswith("|") and not body.endswith("\\|"):
            body = body[:-1]
        out, cur, tick, i = [], [], False, 0
        while i < len(body):
            ch = body[i]
            if ch == "`":
                tick = not tick
                cur.append(ch)
            elif ch == "\\" and i + 1 < len(body) and body[i + 1] == "|":
                cur.append("|")
                i += 1
            elif ch == "|" and not tick:
                out.append("".join(cur))
                cur = []
            else:
                cur.append(ch)
            i += 1
        out.append("".join(cur))
        return out

    block, in_fence = [], False
    for i, ln in enumerate(lines + [""]):
        if FENCE.match(ln):
            in_fence = not in_fence
            block = []
            continue
        if in_fence:
            continue
        if ROW.match(ln):
            block.append((i, ln))
            continue
        if block:
            ref = None
            if len(block) >= 2 and re.match(r"^\s*\|[\s:|-]+\|\s*$", block[1][1]):
                ref = len(_cells(block[1][1]))          # 分隔行最可信
            else:
                # ★ v2.9.189：无分隔行时用**众数**而不是 max。
                #   审核 G1 发现 field-verified-baseline / 版本记录里整块 2 列表被 max 高估成 3~4 列，
                #   于是每行都报 WARN（假阳性）。众数代表这张表真正采用的列数。
                from collections import Counter as _C189
                _cnt = _C189(len(_cells(l)) for _, l in block)
                ref = _cnt.most_common(1)[0][0]
            for j, l in block:
                c = len(_cells(l))
                if c != ref:
                    probs.append(("WARN", "TABLE_COLS", j + 1,
                                  "同表列数不一致：基准 %d 列，本行 %d 列（表首第 %d 行）"
                                  % (ref, c, block[0][0] + 1)))
            block = []

    # ⑤ 连续两个相同块（= 补丁脚本重跑导致重复写入）
    #   ★ 定义：以空行为界切块（**跳过 fenced code**），扔掉无意义的短块后，
    #     若相邻两块**逐字相同**（每行 rstrip 后比较）即判 ERROR。
    #   ★ 三条假阳性护栏（都是实测会撞上的）：
    #     ① 单行且 <40 字符的块（`---` 分隔线、单个表格行）不算 —— 它们天然会重复；
    #     ② 纯分隔线（`---` / `***` / `___`）与表格行即使够长也不算；
    #     ③ 代码块内的内容不参与 —— 两段相同的示例代码是合法排版。
    blocks, cur, in_fence = [], [], False
    for i, ln in enumerate(lines + [""]):
        if FENCE.match(ln):
            in_fence = not in_fence
            cur = []
            continue
        if in_fence:
            continue
        if ln.strip():
            cur.append((i + 1, ln.rstrip()))
            continue
        if cur:
            blocks.append(cur)
            cur = []

    def _significant(blk):
        body = [t for _, t in blk]
        if len(body) >= 2:
            return True
        one = body[0].strip()
        if len(one) < 40:
            return False
        if re.match(r"^(-{3,}|\*{3,}|_{3,})$", one) or ROW.match(one):
            return False
        return True

    sig = [b for b in blocks if _significant(b)]
    for k in range(1, len(sig)):
        prev_b, cur_b = sig[k - 1], sig[k]
        if [t for _, t in prev_b] == [t for _, t in cur_b]:
            probs.append(("ERROR", "BLOCK_DUP", cur_b[0][0],
                          "连续两个相同块：第 %d 行起的 %d 行与第 %d 行起的块逐字相同"
                          "（补丁脚本重跑 / 锚点重复插入）"
                          % (cur_b[0][0], len(cur_b), prev_b[0][0])))

    # ⑤bis 连续 N 行逐字重复（v2.9.186 · H-28）
    #   补 BLOCK_DUP 的缝隙：⑤ 按空行切块，若重复的两块**中间没有空行**（连排 6 行），
    #   就属于同一个块 ⇒ 抓不到。2026-11-04 体检发现 SKILL.md 157~159 / 160~162 就是这种。
    #   ★ 护栏：跳过 fenced code；窗口 ≥3 行；窗口内不得有空行；总长 ≥120 字符
    #     （防「连续 --- 分隔线」「相同示例代码行」等合法重复被判错）。只报第一处，避免刷屏。
    _n28 = 3
    _fence28, _inf28 = set(), False
    for _i28, _l28 in enumerate(lines):
        if FENCE.match(_l28):
            _inf28 = not _inf28
        if _inf28:
            _fence28.add(_i28)
    for _i28 in range(len(lines) - 2 * _n28 + 1):
        if any(_j28 in _fence28 for _j28 in range(_i28, _i28 + 2 * _n28)):
            continue
        _a28 = [x.rstrip() for x in lines[_i28:_i28 + _n28]]
        _b28 = [x.rstrip() for x in lines[_i28 + _n28:_i28 + 2 * _n28]]
        if _a28 != _b28 or not all(x.strip() for x in _a28):
            continue
        if sum(len(x) for x in _a28) < 120:
            continue
        probs.append(("ERROR", "DUP_LINES", _i28 + _n28 + 1,
                      "连续 %d 行逐字重复（第 %d~%d 行 == 第 %d~%d 行）："
                      "补丁重跑 / 锚点重复插入，且两块之间无空行"
                      % (_n28, _i28 + 1, _i28 + _n28,
                         _i28 + _n28 + 1, _i28 + 2 * _n28)))
        break

    # ④ V 编号顺序：**尾部 20 条必须严格升序（ERROR）**，其余非单调只报 WARN
    #   ★ 为什么不一刀切：FV 里存在历史分节（`V-47~V-52` 之类）刻意排在后面，
    #     全文件单调是不成立的前提。真正会出错的是「追加/插入的最新几条」——
    #     实测那次就是 V-772~775 被插到 V-771 之前（尾部局部倒序）。
    vnum, vseen = [], {}
    for i, ln in enumerate(lines):
        m = VHEAD.match(ln)
        if m:
            n = int(m.group(1))
            vnum.append((i + 1, n))
            vseen.setdefault(n, []).append(i + 1)
    for k in range(1, len(vnum)):
        if vnum[k][1] < vnum[k - 1][1]:
            tail = vnum[-20:]
            is_tail = (vnum[k] in tail) or (k >= len(vnum) - 20)
            lvl = "ERROR" if is_tail else "WARN"
            probs.append((lvl, "V_ORDER", vnum[k][0],
                          "编号倒序：第 %d 行 V-%d 出现在第 %d 行 V-%d 之后%s"
                          % (vnum[k][0], vnum[k][1], vnum[k - 1][0], vnum[k - 1][1],
                             "" if is_tail else "（历史分节，仅提示）")))
    for n, where in vseen.items():
        if len(where) > 1:
            probs.append(("ERROR", "V_DUP", where[1], "重复编号 V-%d（另见第 %d 行）"
                          % (n, where[0])))

    stats = {"lines": len(lines), "crlf": crlf, "lf": lf, "vcount": len(vnum)}
    return probs, stats


def check_file(path, quiet=False):
    text = read(path)
    probs, stats = check_text(text, os.path.basename(path))
    errs = [p for p in probs if p[0] == "ERROR"]
    if not quiet:
        tag = "OK  " if not errs else "FAIL"
        extra = ""
        if stats["vcount"]:
            extra = " · V 条目 %d" % stats["vcount"]
        print("  [%s] %-52s %d 行%s" % (tag, os.path.basename(path)[:52],
                                        stats["lines"], extra))
        for lvl, code, ln, msg in probs:
            print("        %-5s %-10s L%-6d %s" % (lvl, code, ln, msg))
    return errs


def scan(root, quiet=False):
    files = []
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in sorted(fn):
            if f.lower().endswith(TEXT_EXT):
                files.append(os.path.join(dp, f))
    print("=" * 78)
    print("文档结构自检 · %s（%d 个文本文件）" % (root, len(files)))
    print("=" * 78)
    bad = 0
    for p in files:
        e = check_file(p, quiet=quiet)
        if e:
            bad += 1
    print("-" * 78)
    if bad:
        print("⇒ **不允许**：%d / %d 个文件有结构错误（断表 / 编号倒序 / 行尾混用 / 重复块）"
              % (bad, len(files)))
        return 2
    print("⇒ 通过：%d 个文件均无断表、无编号倒序、无行尾混用、无重复块" % len(files))
    return 0


def diff(old_path, new_path, ctx=2):
    """结构差分 + 接缝打印：每一处改动都带前后各 ctx 行，供人肉眼确认没吞东西。"""
    a = split_lines(read(old_path))
    b = split_lines(read(new_path))
    # ★ 必须取**整行**文本：早先写成 m.group(0)，而正则 `^(#{1,6})\s` 的 group(0) 只有
    #   `## ` 三个字符 ⇒ 所有标题都变成同一个字符串，`lost` 恒为空（自证当场抓到）。
    a_h = [l.strip() for l in a if HEAD.match(l)]
    b_h = [l.strip() for l in b if HEAD.match(l)]
    lost = [h for h in a_h if h not in b_h]
    added = [h for h in b_h if h not in a_h]

    print("=" * 78)
    print("结构差分：%s → %s" % (os.path.basename(old_path), os.path.basename(new_path)))
    print("=" * 78)
    print("  行数 %d → %d · 标题 %d → %d" % (len(a), len(b), len(a_h), len(b_h)))
    if lost:
        print("  ★ 丢失的标题 %d 个（很可能是被替换锚点吞掉的）：" % len(lost))
        for h in lost:
            print("      - %s" % h[:90])
    if added:
        print("  新增标题 %d 个：" % len(added))
        for h in added[:12]:
            print("      + %s" % h[:90])

    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    n = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        n += 1
        print("-" * 78)
        print("[%s] 旧 %d~%d 行 → 新 %d~%d 行" % (tag, i1 + 1, i2, j1 + 1, j2))
        print("  · 接缝·前 %d 行：" % ctx)
        for k in range(max(0, j1 - ctx), j1):
            print("      %5d | %s" % (k + 1, b[k][:110]))
        if tag in ("replace", "delete"):
            print("  · 被替换/删除（旧）：")
            for k in range(i1, min(i2, i1 + 12)):
                print("      %5d - %s" % (k + 1, a[k][:110]))
        if tag in ("replace", "insert"):
            print("  · 新写入：")
            for k in range(j1, min(j2, j1 + 12)):
                print("      %5d + %s" % (k + 1, b[k][:110]))
        print("  · 接缝·后 %d 行：" % ctx)
        for k in range(j2, min(len(b), j2 + ctx)):
            print("      %5d | %s" % (k + 1, b[k][:110]))
    print("-" * 78)
    print("  改动块 %d 处" % n)

    probs, _ = check_text(read(new_path), os.path.basename(new_path))
    errs = [p for p in probs if p[0] == "ERROR"]
    if errs:
        print("  ★ 新文件仍有 %d 处结构错误：" % len(errs))
        for lvl, code, ln, msg in errs:
            print("      %-10s L%-6d %s" % (code, ln, msg))
    print("⇒ %s" % ("**有章节被吞，必须补回**" if lost else "无章节丢失"
                    + ("；但存在结构错误" if errs else "，结构也干净")))
    return 3 if lost else (2 if errs else 0)


# ---------------------------------------------------------------- 自证
BAD_CASES = [
    ("断表", "| a | b |\n| c | d |\n\n| e | f |\n| g | h |\n", "TABLE_GAP"),
    ("编号倒序", "### V-780\n\ntext\n\n### V-779\n\ntext\n", "V_ORDER"),
    ("编号重复", "### V-700\n\ntext\n\n### V-700\n\ntext\n", "V_DUP"),
    ("行尾混用", "aaa\r\nbbb\nccc\r\n", "EOL_MIX"),
    # ★ 2026-10-31 v2.9.118 的真实事故复刻：9 行块逐字重复，中间只隔一个空行
    ("重复块", "## 计数\n\n> **计数订正（示例）**：\n> 标题 1 → 2\n> 编号上界 3 → 4\n"
                "> 表 A 5 → 6\n> 台账 7 → 8\n\n"
                "## 计数\n\n> **计数订正（示例）**：\n> 标题 1 → 2\n> 编号上界 3 → 4\n"
                "> 表 A 5 → 6\n> 台账 7 → 8\n", "BLOCK_DUP"),
    # ★ 2026-11-04 v2.9.186：SKILL.md 资源索引表被一段 KYSEC 正文劈开的真实事故复刻
    ("表内夹正文", "| a | b |\n|---|---|\n| 1 | 2 |\n"
                   "★ 这段内容被误插进了表格中间，它既不是空行也不是表格行，把一行劈成了两半。\n"
                   "| 3 | 4 |\n", "TABLE_INTRUDER"),
    # ★ 同一次事故：--writeback 三行段落连排重复两遍，中间没有空行 ⇒ BLOCK_DUP 抓不到
    ("连续行重复",
     "AAA 第一行：这段必须足够长才不会被短块护栏过滤，实测要求窗口总长不少于一百二十字符。\n"
     "BBB 第二行：这段必须足够长才不会被短块护栏过滤，实测要求窗口总长不少于一百二十字符。\n"
     "CCC 第三行：这段必须足够长才不会被短块护栏过滤，实测要求窗口总长不少于一百二十字符。\n"
     "AAA 第一行：这段必须足够长才不会被短块护栏过滤，实测要求窗口总长不少于一百二十字符。\n"
     "BBB 第二行：这段必须足够长才不会被短块护栏过滤，实测要求窗口总长不少于一百二十字符。\n"
     "CCC 第三行：这段必须足够长才不会被短块护栏过滤，实测要求窗口总长不少于一百二十字符。\n",
     "DUP_LINES"),
]

GOOD = ("# 标题\n\n| a | b |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |\n\n### V-100\n\ntext\n\n"
        "### V-101\n\ntext\n")

# ★ 假阳性护栏：两张表连着写（各有表头 + 分隔行）是**合法排版**，不得判成断表。
GOOD_TWO_TABLES = ("| T1 | x |\n|---|---|\n| a | b |\n\n| # | y | 结果 |\n|---|---|---|\n| 1 | z | ok |\n")

# ★ 子编号护栏：`### V-372.0` / `### V-372.1` 是子节编号，不得判成「重复 V-372」。
GOOD_SUBNUM = "### V-372.0\n\n甲\n\n### V-372.1\n\n乙\n"

# ★ 重复块的三条护栏（都得放行，否则门禁会被关掉）
#   ① 两段相同的**示例代码**（fenced）；② 相邻的 `---` 分隔线；③ 单行短块（表格行）
GOOD_DUP_FENCE = "```\nfoo()\nbar()\n```\n\n```\nfoo()\nbar()\n```\n"
GOOD_DUP_SEP = "## A\n\ntext\n\n---\n\n---\n\ntext2\n"

# ★ H-27 护栏：两张表连写、中间有一句说明，但**新表自带表头+分隔行** ⇒ 合法排版，不得判 TABLE_INTRUDER
GOOD_TWO_TABLES_WITH_NOTE = ("| T1 | x |\n|---|---|\n| a | b |\n\n"
                             "这里是一段合法的说明文字，用于分隔两张各自独立的表。\n\n"
                             "| # | y | 结果 |\n|---|---|---|\n| 1 | z | ok |\n")
# ★ H-28 护栏：连续短行重复（分隔线/短标记）不得判 DUP_LINES
GOOD_SHORT_REPEAT = "---\n---\n---\n---\n---\n---\n"


def selftest():
    ok = True
    print("■ 坏样本（必须全部被抓）")
    for name, text, want in BAD_CASES:
        probs, _ = check_text(text)
        codes = {p[1] for p in probs if p[0] == "ERROR"}
        good = want in codes
        ok &= good
        print("  [%s] %-8s 期望 %-10s 实际 %s" % ("PASS" if good else "FAIL", name, want,
                                                sorted(codes) or "无"))
    print("■ 好样本（必须放行）")
    for gname, gtext in (("干净样例", GOOD), ("两张表连写", GOOD_TWO_TABLES),
                         ("子编号 V-x.0/.1", GOOD_SUBNUM),
                         ("相同示例代码", GOOD_DUP_FENCE), ("相邻分隔线", GOOD_DUP_SEP),
                         ("两表夹说明", GOOD_TWO_TABLES_WITH_NOTE),
                         ("连续短行重复", GOOD_SHORT_REPEAT)):
        probs, _ = check_text(gtext)
        errs = [p for p in probs if p[0] == "ERROR"]
        ok &= not errs
        print("  [%s] %-12s 期望 无错误 实际 %s"
              % ("PASS" if not errs else "FAIL", gname, [p[1] for p in errs] or "无"))

    print("■ 差分（必须抓到「章节被吞」）")
    import tempfile
    d = tempfile.mkdtemp(prefix="seam_")
    try:
        old = os.path.join(d, "old.md")
        new = os.path.join(d, "new.md")
        io.open(old, "w", encoding="utf-8", newline="").write(
            "# T\n\n## A\n\nalpha\n\n## B\n\nbeta\n")
        io.open(new, "w", encoding="utf-8", newline="").write(
            "# T\n\n## B\n\nbeta\n")   # 模拟锚点把 ## A 吞掉
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = diff(old, new)
        out = buf.getvalue()
        good = rc == 3 and "## A" in out
        ok &= good
        print("  [%s] 吞章节  退码 %d（应 3）· 输出含「## A」=%s"
              % ("PASS" if good else "FAIL", rc, "## A" in out))
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)

    print("⇒ 自证：%s" % ("全部通过 ✅" if ok else "存在失效项 ❌"))
    return 0 if ok else 4


def main(argv):
    if "--selftest" in argv:
        return selftest()
    if "--scan" in argv:
        k = argv.index("--scan")
        return scan(argv[k + 1] if k + 1 < len(argv) else ".")
    if "--file" in argv:
        k = argv.index("--file")
        if k + 1 >= len(argv):
            print("用法：--file <path>")
            return 5
        errs = check_file(argv[k + 1])
        return 2 if errs else 0
    if "--diff" in argv:
        k = argv.index("--diff")
        if k + 2 >= len(argv):
            print("用法：--diff <旧> <新>")
            return 5
        return diff(argv[k + 1], argv[k + 2])
    print(__doc__)
    return 5


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
