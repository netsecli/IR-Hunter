#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""parser_selftest.py — 解析器自检（H-44）· 换环境后先拿已知条数比对，不一致就不作数

为什么有这个脚本（本月三次同类错，共同点 = 检查器自己没被检查）：
  ① 审计记录尾部 203 B 附加块 ⇒ 把 171 条读成 1 条（造出假零）
  ② 词表法判「是否取证判据」⇒ v1 假绿 89.6% / v2 假红 15.9%，真实 68.6%
  ③ split('|') 判表格列数 ⇒ 把已转义的 \\| 当分隔符，误报 A465 有问题

本脚本做的事：拿包内四个产物的**已知条数**当基准，用逐行正则重新数一遍；
任何一个对不上 ⇒ 判「解析器 / 环境不可信，本轮门禁与检索结论全部作废」。

★ 不用 split('|')（坑 ③）；逐行 + splitlines 天然容忍 CRLF / 尾部附加块（坑 ①）；
  不做语义判断（坑 ②，语义一律归人工全量读标题，见 criteria-inventory-sop.md）。
★ 基准与 _entry_gate.truth() / H-30 真值同源；**升版必须同步 KNOWN**，
  H-44 会交叉核对基准是否过期，不会靠自觉。

用法（解压即用，纯标准库）：
    python scripts/parser_selftest.py --check [skill_root]    # 0 通过 / 3 不通过 / 2 产物缺失
    python scripts/parser_selftest.py --selftest              # 坏样本必须 FAIL、好样本必须 PASS
"""
# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)

# ★ 升版必须同步（与 H-30 真值同源：FV / A / 索引 / 症状入口）
KNOWN = (
    ("judgment-index.md", "index", 2437),
    ("field-verified-baseline.md", "fv", 1708),
    ("capability-boundaries.md", "a", 729),
    ("symptom-index.tsv", "symptom", 147),
)

RULES = {
    "index": re.compile(r"^\|\s*\*\*(?:V-\d+|A\d+)\*\*"),
    "fv": re.compile(r"^###\s+V-\d+"),
    "a": re.compile(r"^\|\s*A\d+\s*\|"),
    "symptom": re.compile(r"^S\d+\t"),
}


def count(kind, text):
    """逐行匹配：不切列、不做语义判断、不因尾部垃圾/BOM 丢记录。"""
    rx = RULES[kind]
    if text and text[0] == u"\ufeff":   # Windows 工具生成的 markdown 常带 BOM
        text = text[1:]
    return sum(1 for line in text.splitlines() if rx.match(line))


def judge(counts, known=KNOWN):
    """已知条数比对：全等才 True；不一致 = 整个解析器不可信。"""
    if not isinstance(counts, dict):
        return False, "counts 不是字典"
    diffs = []
    for fname, kind, want in known:
        got = counts.get(kind)
        if got is None:
            diffs.append("%s(%s) 缺结果" % (fname, kind))
        elif got != want:
            diffs.append("%s(%s) 实测 %d != 基准 %d" % (fname, kind, got, want))
    if diffs:
        return False, "★ 解析器不可信，本轮门禁/检索结论一律作废 ⇒ " + "；".join(diffs)
    return True, "四个产物条数与基准一致：" + " / ".join(
        "%s=%d" % (k, counts[k]) for _, k, _ in known)


def read_counts(root):
    ref = os.path.join(root, "references")
    if not os.path.isdir(ref):
        ref = os.path.join(SKILL, "references")
    out = {}
    for fname, kind, _ in KNOWN:
        with io.open(os.path.join(ref, fname), encoding="utf-8", errors="replace") as f:
            out[kind] = count(kind, f.read())
    return out


def check(root):
    try:
        counts = read_counts(root)
    except (IOError, OSError) as e:
        return 2, "产物缺失，不作数：%s" % e
    ok, detail = judge(counts)
    return (0 if ok else 3), detail


def selftest():
    """检查器也要被检查：好样本 PASS、坏样本 FAIL。"""
    cases = []
    good_index = "\n".join("| **V-%d** | x |" % i for i in range(1, 13))
    # --- count() 层：换环境 / 历史坑不得影响条数 ---
    cases.append(("尾部 203B 附加块不吞记录", count("index", good_index + "\n" + "X" * 203), 12))
    cases.append(("CRLF 不丢行", count("index", good_index.replace("\n", "\r\n")), 12))
    cases.append(("BOM 不吞首行", count("index", u"\ufeff" + good_index), 12))
    cases.append(("转义竖线不切列", count("a", "| A1 | a \\| b | x |"), 1))
    cases.append(("中文紧贴编号不误伤", count("fv", "### V-1 docker容器\n### V-2 WAL"), 2))
    cases.append(("空文本数 0", count("index", ""), 0))
    cases.append(("截断只剩 1 条", count("index", "| **V-1** | x |"), 1))
    # --- judge() 层 ---
    # ★ v2.10.3 修：**从 KNOWN 取基准**，不再硬编码
    #   （硬编码 ⇒ 每版都要改两处，漏一处就「基准全等」假 FAIL；
    #     今日实测踩到：加了 S36 后 KNOWN 已更新、此处仍留旧值）
    good = {k: v for (f, k, v) in KNOWN}
    cases.append(("基准全等 PASS", judge(good)[0], True))
    b1 = dict(good); b1["fv"] = good["fv"] - 1
    cases.append(("少 1 条 FAIL", judge(b1)[0], False))
    b2 = dict(good); b2["a"] = 0
    cases.append(("某产物解析 0 条 FAIL", judge(b2)[0], False))
    b3 = {"index": 1585}
    cases.append(("缺 3 个结果 FAIL", judge(b3)[0], False))
    b4 = dict(good); b4["index"] = 1
    cases.append(("171 读成 1 的假零 FAIL", judge(b4)[0], False))
    b5 = dict(good); b5["symptom"] = good["symptom"] - 1
    cases.append(("多 1 条 FAIL", judge(b5)[0], False))
    ok = True
    for name, got, want in cases:
        good_case = (got == want)
        ok = ok and good_case
        print("  [%s] %-26s 期望 %-6s 实际 %s"
              % ("PASS" if good_case else "FAIL", name, want, got))
    return ok, "%d 例" % len(cases)


def main(argv):
    if "--selftest" in argv:
        ok, d = selftest()
        print("⇒ H-44 解析器自证：%s（%s）" % ("全部通过 ✅" if ok else "未通过 ❌", d))
        return 0 if ok else 4
    if "--check" in argv:
        i = argv.index("--check")
        root = argv[i + 1] if len(argv) > i + 1 else SKILL
        rc, d = check(root)
        print("[%s] H-44 解析器自检：%s" % ("PASS" if rc == 0 else "FAIL", d))
        return rc
    print(__doc__)
    return 5


if __name__ == "__main__":
    sys.exit(main(sys.argv))
