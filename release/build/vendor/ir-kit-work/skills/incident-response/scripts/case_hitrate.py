# -*- coding: utf-8 -*-
"""现场话术命中率：验证「接报那一刻专家听不听得懂」，不是验证包内一致性。

★ 为什么存在：v2.10.88 之前所有门禁都在查包内一致性（计数、悬空、结构），
  没有一条站在「客户说了一句人话」这个入口上。实测 20 句现场说法只有 7 句能一跳命中，
  而其中 8/9 的零结果其实是「包里有内容、按现场说法查不到」——零结果在冒充「没有能力」。

用法：
  python scripts/case_hitrate.py            # 打印报告，不卡阈值（给人看）
  python scripts/case_hitrate.py --check    # 低于阈值退 1（给门禁用）

★ 口径：只统计「期望有对应症状」的句子（期望列写 '-' 的不计入分母）——
  「需要出报告」「内存镜像已拿到」不是症状，「杀软被关」是包内确无入口，都不该拉低命中率。
"""
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import case_route as cr

REF = os.path.join(os.path.dirname(HERE), "references")
CASES = os.path.join(REF, "case-realistic-phrases.tsv")

MIN_HIT = 0.80   # 一跳命中率下限（低于即 FAIL）
MAX_ZERO = 0.15  # 期望命中却零结果的比例上限


def load():
    out = []
    for ln in io.open(CASES, encoding="utf-8").read().split("\n"):
        if not ln.strip() or ln.startswith("#"):
            continue
        p = ln.split("\t")
        if len(p) < 2:
            continue
        out.append((p[0].strip(), p[1].strip(), (p[2].strip() if len(p) > 2 else "")))
    return out


def run():
    rows = load()
    want = [(q, w, n) for q, w, n in rows if w != "-"]
    hit = bad = zero = 0
    miss, wrong = [], []
    for q, w, n in want:
        got = [h[0] for h in cr.match(q)]
        if not got:
            zero += 1
            miss.append(q)
        elif w in got:
            hit += 1
        else:
            bad += 1
            wrong.append("%s → %s（期望 %s）" % (q, ",".join(got), w))
    total = len(want)
    rate = hit / total if total else 0.0
    zrate = zero / total if total else 0.0
    print("=" * 70)
    print("现场话术命中率（%d 句，其中要求命中的 %d 句）" % (len(rows), total))
    print("=" * 70)
    print("  一跳命中且指向正确 : %d / %d = %.0f%%" % (hit, total, 100 * rate))
    print("  零结果            : %d / %d = %.0f%%" % (zero, total, 100 * zrate))
    print("  命中了但指向错     : %d" % bad)
    if miss:
        print("\n  零结果（要补别名或补症状入口）：")
        for q in miss:
            print("    - %s" % q)
    if wrong:
        print("\n  指向错误（要查是否别名过泛）：")
        for w in wrong:
            print("    - %s" % w)
    ok = rate >= MIN_HIT and zrate <= MAX_ZERO
    print("\n  阈值：一跳 >= %.0f%% 且零结果 <= %.0f%% ⇒ %s"
          % (100 * MIN_HIT, 100 * MAX_ZERO, "PASS" if ok else "FAIL"))
    return ok


if __name__ == "__main__":
    ok = run()
    if "--check" in sys.argv:
        sys.exit(0 if ok else 1)
