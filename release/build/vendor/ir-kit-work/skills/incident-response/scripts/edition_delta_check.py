# -*- coding: utf-8 -*-
"""校验 references/edition-delta.md 里的编号与文件引用是否真实存在。

★ 纪律：这张对照表是「可回查」的凭据，所以它自己必须被检查 ——
  任何 V 号 / A 号 / 文件路径指向不存在的东西，都等于把套话伪装成实测。

用法：
    python scripts/edition_delta_check.py                # 校验本表，退 0 = 通过 / 1 = 失败
    python scripts/edition_delta_check.py --selftest     # 自带 8 例自证（编号/路径坏样本 + 计数行两条 + 缺行）

★ 只校验本表，不校验整包；区间写法 V-100~V-110 会展开逐个核对。
"""
from __future__ import annotations

import io
import os
import re
import sys

SD = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(SD, "references", "edition-delta.md")
FV = os.path.join(SD, "references", "field-verified-baseline.md")
CB = os.path.join(SD, "references", "capability-boundaries.md")

V_RX = re.compile(r"\bV-(\d+)\b")
A_RX = re.compile(r"\bA(\d+)\b")
RANGE_RX = re.compile(r"\bV-(\d+)\s*[~～]\s*(?:V-)?(\d+)\b")
PATH_RX = re.compile(r"`((?:references|scripts|templates)/[A-Za-z0-9._-]+)`")


def _read(p):
    with io.open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def load_ids():
    vs = set(int(x) for x in re.findall(r"(?m)^### V-(\d+)\b", _read(FV)))
    aa = set(int(x) for x in re.findall(r"(?m)^\|\s*A(\d+)\s*\|", _read(CB)))
    if not vs or not aa:
        raise SystemExit("ABORT: FV/表 A 解析到 0 条 ⇒ 按假零处理")
    return vs, aa


def check(text, vs, aa, root, require_counts=False):
    """返回 (ok, 报告行列表)。"""
    vnums = [int(x) for x in V_RX.findall(text)]
    for m in RANGE_RX.finditer(text):
        lo, hi = int(m.group(1)), int(m.group(2))
        if 0 < hi - lo <= 500:
            vnums.extend(range(lo, hi + 1))
    anums = [int(x) for x in A_RX.findall(text)]
    paths = PATH_RX.findall(text)

    bad_v = sorted(set(x for x in vnums if x not in vs))
    bad_a = sorted(set(x for x in anums if x not in aa))
    bad_p = sorted(set(p for p in paths if not os.path.isfile(os.path.join(root, p))))
    # ★ 作废能力行不能当卖点：引用 A57/A58/A60/A61/A299 这类「已作废」行，
    #   还会让 prework_gate --coverage 的「实际待补 N 条」分支不打印（H-37 按假零 FAIL）。
    _cb10 = _read(os.path.join(root, "references", "capability-boundaries.md"))
    dead_a = set(int(x) for x in re.findall(
        r"(?m)^\|\s*A(\d+)\s*\|.*?已作废", _cb10))
    bad_dead = sorted(set(anums) & dead_a)

    rep = [
        "V 号 %d 个（唯一 %d）· A 号 %d 个（唯一 %d）· 路径 %d 个（唯一 %d）"
        % (len(vnums), len(set(vnums)), len(anums), len(set(anums)), len(paths), len(set(paths))),
    ]
    ok = True
    if bad_v:
        ok = False
        rep.append("悬空 V 号：%s" % ", ".join("V-%d" % x for x in bad_v[:12]))
    if bad_a:
        ok = False
        rep.append("悬空 A 号：%s" % ", ".join("A%d" % x for x in bad_a[:12]))
    if bad_dead:
        ok = False
        rep.append("引用已作废能力行：%s" % ", ".join("A%d" % x for x in bad_dead[:12]))
    if bad_p:
        ok = False
        rep.append("死引用：%s" % ", ".join(bad_p[:12]))
    # ★ v2.10.96 (V-1603)：把「当前进阶版」计数行也纳入机器复算。
    #   由来：v2.10.95 发版后该行仍写着 v2.10.94 / 1587 / 725 / 2312，而实际是
    #   1590 / 726 / 2316 —— 本校验器当时仍 PASS，因为它只查编号可回查、不看计数。
    #   口径：FV 条数 / A 行数 / 索引（= 两者之和）三者都要与产物重算一致；
    #   缺该行按假零处理（require_counts=True 时），不许「没写就当通过」。
    if require_counts or "**当前进阶版**" in text:
        _row = next((l for l in text.splitlines() if l.startswith("| **当前进阶版**")), None)
        if not _row:
            ok = False
            rep.append("缺「当前进阶版」计数行 ⇒ 仪器没接对，按假零处理")
        else:
            _nums = re.findall(r"\*\*(\d+)\*\*", _row)
            _got = tuple(int(x) for x in _nums[:3])
            _exp = (len(set(vs)), len(set(aa)), len(set(vs)) + len(set(aa)))
            if len(_got) < 3:
                ok = False
                rep.append("「当前进阶版」行只解析到 %d 个数字 ⇒ 解析可能失效，按假零处理" % len(_got))
            elif _got != _exp:
                ok = False
                rep.append("当前进阶版计数行 %d/%d/%d ≠ 实际 %d/%d/%d（FV/A/索引）"
                           % (_got + _exp))
            else:
                rep.append("当前进阶版计数行 = 实际（%d/%d/%d）" % _exp)
    if ok:
        rep.append("全部可回查 ✓")
    return ok, rep


def selftest(vs, aa, root):
    good = ("| 域 | `V-1014` · `V-1586` | `A7` · `A728` | "
            "`references/ransomware-response.md` · `scripts/case_route.py` |")
    # ★ v2.10.96：计数行两条（写错 / 缺失）—— 「当前 X」必须能机器复算（V-1603）
    row_ok = "| **当前进阶版** | `v2.10.96` | **%d** | **%d** | **%d** | 见当版上传说明 |" % (
        len(set(vs)), len(set(aa)), len(set(vs)) + len(set(aa)))
    row_bad = "| **当前进阶版** | `v2.10.94` | **1587** | **725** | **2312** | 见当版上传说明 |"
    cases = [
        ("好样本（真实编号+真实文件）", good, True, False),
        ("坏样本·悬空 V 号", good + " `V-9999`", False, False),
        ("坏样本·悬空 A 号", good + " `A9999`", False, False),
        ("坏样本·引用已作废能力行", good + " `A299`", False, False),
        ("坏样本·死引用", good + " `references/not-exist.md`", False, False),
        ("好样本·计数行与实际一致", good + "\n" + row_ok, True, False),
        ("坏样本·计数行写错（漂一版）", good + "\n" + row_bad, False, False),
        ("坏样本·计数行缺失", good, False, True),
    ]
    bad = 0
    for name, text, want, need in cases:
        got, rep = check(text, vs, aa, root, require_counts=need)
        ok = got == want
        bad += 0 if ok else 1
        print("  [%s] %-26s 期望 %s / 实际 %s | %s"
              % ("PASS" if ok else "FAIL", name,
                 "通过" if want else "拦下", "通过" if got else "拦下",
                 rep[-1][:70]))
    print("⇒ 自证 %d 例，失败 %d" % (len(cases), bad))
    return 0 if bad == 0 else 1


def main():
    if not os.path.isfile(DOC):
        print("FAIL: 缺 references/edition-delta.md")
        return 1
    vs, aa = load_ids()
    if "--selftest" in sys.argv:
        return selftest(vs, aa, SD)
    ok, rep = check(_read(DOC), vs, aa, SD, require_counts=True)
    for line in rep:
        print(("  " if line.startswith(("V 号", "全部")) else "  ") + line)
    print("⇒ %s" % ("PASS：对照表全部可回查" if ok else "FAIL：对照表存在悬空编号或死引用"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
