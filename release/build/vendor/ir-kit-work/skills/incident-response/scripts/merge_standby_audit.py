#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把主备两台的审计导出合成一条时间轴，并把「谁在写、谁断了、哪段两头都有」标出来。

背景：审计日志不进流复制（见 database-forensics.md §34.4），主备切换后**两台各有一份互不相交的审计**；
只查一台必漏（§34.5 / §35.2）。这个工具解决"两份怎么合起来看"。

输入：两台各自导出的 TSV，每行 `时间|类型|用户名|详情`（时间形如 2026-11-03 20:20:17+08）
      导出 SQL：
        \\pset tuples_only on
        \\pset format unaligned
        \\pset fieldsep '|'
        select time::text, type, coalesce(username,'-'), coalesce(left(detail_info,60),'-')
        from pg_query_audit('<起>','<止>') order by time;
用法：
    merge_standby_audit.py A.tsv B.tsv [--label-a 主库] [--label-b 备库] [--gap 5] [--no-skew]
输出：分段统计 + 空档清单 + 重叠区间（重叠即"两台同时在写"）。

只读；不改任何文件；不联网。
"""
# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import io
import sys
from collections import OrderedDict


def parse_tsv(path):
    rows = []
    for line in io.open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line or line.count("|") < 3:
            continue
        parts = line.split("|")
        t = parts[0].strip()
        # 只要 `YYYY-MM-DD HH:MM:SS` 这一段，容忍 +08 / 毫秒
        if len(t) < 19 or t[4] != "-" or t[13] != ":":
            continue
        rows.append((t[:19], parts[1].strip(), parts[2].strip(), "|".join(parts[3:]).strip()))
    rows.sort(key=lambda r: r[0])
    return rows


def best_skew(rows_a, rows_b, lo=-600, hi=600, step=5):
    """找使「同源重合度最高」的时间偏移（秒）。

    为什么要这一步：两台机器时钟差几十秒时，同一批记录会落到不同分钟里，
    直接合并会把**同源历史**判成「并行重叠」＝误报脑裂（实测：慢 30 秒就能让 339/339 变成 220/224）。
    所以先用 (type, user) 做粗配准，找出 B 相对 A 的整体偏移，再按校正后的时间分段。
    """
    from datetime import datetime, timedelta

    def fmt(d):
        return d.strftime("%Y-%m-%d %H:%M")

    def dt(s):
        return datetime.strptime(s, "%Y-%m-%d %H:%M:%S")

    base_a = {}
    for r in rows_a:
        base_a.setdefault((r[1], r[2]), set()).add(fmt(dt(r[0])))
    best, best_hit = 0, -1
    for k in range(lo, hi + 1, step):
        hit = 0
        for r in rows_b:
            key = (r[1], r[2])
            if key in base_a and fmt(dt(r[0]) + timedelta(seconds=k)) in base_a[key]:
                hit += 1
        if hit > best_hit:
            best, best_hit = k, hit
    return best, best_hit


def shift_rows(rows, sec):
    from datetime import datetime, timedelta

    if not sec:
        return rows
    out = []
    for r in rows:
        d = datetime.strptime(r[0], "%Y-%m-%d %H:%M:%S") + timedelta(seconds=sec)
        out.append((d.strftime("%Y-%m-%d %H:%M:%S"), r[1], r[2], r[3]))
    return out


def minute_key(ts):
    return ts[:16]  # YYYY-MM-DD HH:MM


def selftest():
    """坏样本自证（2026-11-11 补）：本脚本最危险的坏法是「两侧解析到 0 条还报正常」——
    主备切换后拿它判「谁在写」，判错等于把证据链判反。"""
    import os
    import shutil
    import subprocess
    import tempfile
    d = tempfile.mkdtemp(prefix="mgsa_")
    try:
        a = os.path.join(d, "A.tsv")
        b = os.path.join(d, "B.tsv")
        e = os.path.join(d, "E.tsv")
        with io.open(a, "w", encoding="utf-8", newline="") as f:
            for m in range(0, 5):
                f.write(u"2026-01-01 00:0%d:00|QUERY|root|a%d\n" % (m, m))
        with io.open(b, "w", encoding="utf-8", newline="") as f:
            for m in range(20, 26):
                f.write(u"2026-01-01 00:%02d:00|QUERY|root|b%d\n" % (m, m))
        io.open(e, "w", encoding="utf-8").write(u"")
        me = os.path.abspath(__file__)
        r1 = subprocess.run([sys.executable, me, a, b], capture_output=True, text=True, timeout=120)
        o1 = (r1.stdout or "") + (r1.stderr or "")
        r2 = subprocess.run([sys.executable, me, e, e], capture_output=True, text=True, timeout=120)
        r3 = subprocess.run([sys.executable, me], capture_output=True, text=True, timeout=120)
        cases = [
            (u"正常两文件 rc=0", 0, r1.returncode),
            (u"输出含两侧条数", True, (u"5 条" in o1 and u"6 条" in o1)),
            (u"两侧全空 rc!=0", True, r2.returncode != 0),
            (u"缺参数 rc!=0", True, r3.returncode != 0),
        ]
        bad = 0
        print("merge_standby_audit --selftest")
        for name, want, got in cases:
            ok = (want == got)
            bad += (not ok)
            print("  %-22s 期望 %-5s 实际 %-5s ⇒ %s"
                  % (name, want, got, "PASS" if ok else "**FAIL**"))
        print("合计 %d 例，失守 %d" % (len(cases), bad))
        return 0 if bad == 0 else 1
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    args = sys.argv[1:]
    if args and args[0] == "--selftest":
        return selftest()
    if len(args) < 2:
        sys.exit(__doc__)
    fa, fb = args[0], args[1]
    la, lb = "A", "B"
    gap_min = 5
    no_skew = False
    i = 2
    while i < len(args):
        if args[i] == "--label-a":
            la = args[i + 1]
            i += 2
        elif args[i] == "--label-b":
            lb = args[i + 1]
            i += 2
        elif args[i] == "--gap":
            gap_min = int(args[i + 1])
            i += 2
        elif args[i] == "--no-skew":
            no_skew = True
            i += 1
        else:
            i += 1

    A = parse_tsv(fa)
    B = parse_tsv(fb)
    if not A and not B:
        sys.exit("两侧都没有解析到记录（检查导出格式是否为 时间|类型|用户|详情）")

    print("=" * 72)
    print("主备审计合并 · 只读")
    print("=" * 72)
    for lab, rows in ((la, A), (lb, B)):
        if rows:
            print("  %-8s %5d 条  %s ~ %s" % (lab, len(rows), rows[0][0], rows[-1][0]))
        else:
            print("  %-8s %5d 条  （空）" % (lab, 0))

    # ★ 先做时钟配准：不校正就分段会误判（见 best_skew 注释）
    skew, hits = 0, 0
    if A and B and not no_skew:
        skew, hits = best_skew(A, B)
        if skew:
            B = shift_rows(B, -skew)
            print("  ⚠ 检测到时钟偏移：%s 相对 %s %s %d 秒（已自动校正；配准命中 %d 条）"
                  % (lb, la, "慢" if skew > 0 else "快", abs(skew), hits))
        else:
            print("  时钟配准：两侧无整体偏移（配准命中 %d 条）" % hits)

    # 按分钟聚合
    ma, mb = OrderedDict(), OrderedDict()
    for r in A:
        ma.setdefault(minute_key(r[0]), []).append(r)
    for r in B:
        mb.setdefault(minute_key(r[0]), []).append(r)

    # ★ 「两侧都有」不等于脑裂：备库若是 basebackup 建出来的，它天然带着主库那段历史（同源重叠）。
    #   区分办法：比对同一分钟内两侧记录的「时间+类型+用户」集合重合度。
    #   重合高 ⇒ 同源（拷来的历史）；重合低 ⇒ 并行（两台各写各的 = 真脑裂）。
    def sig(rows):
        return set((r[0], r[1], r[2]) for r in rows)

    def overlap_ratio(k):
        sa, sb = sig(ma.get(k, [])), sig(mb.get(k, []))
        if not sa or not sb:
            return None
        inter = len(sa & sb)
        return inter / float(max(len(sa), len(sb)))

    keys = sorted(set(ma) | set(mb))
    if not keys:
        sys.exit("没有可用的分钟键")

    # 分段落（相邻分钟判定相同则合并）
    segs = []
    for k in keys:
        na, nb = len(ma.get(k, [])), len(mb.get(k, []))
        if na and nb:
            r = overlap_ratio(k)
            tag = "同源重叠" if (r is not None and r >= 0.9) else "并行重叠"
        elif na:
            tag = "仅 " + la
        elif nb:
            tag = "仅 " + lb
        else:
            tag = "都无"
        if segs and segs[-1][2] == tag:
            segs[-1][1] = k
            segs[-1][3] += na
            segs[-1][4] += nb
        else:
            segs.append([k, k, tag, na, nb])

    print("\n" + "-" * 72)
    print("分段（按分钟；相邻同判定合并）")
    print("-" * 72)
    print("  %-17s %-17s %-10s %6s %6s" % ("起", "止", "判定", la, lb))
    both = []
    for s in segs:
        print("  %-17s %-17s %-10s %6d %6d" % (s[0], s[1], s[2], s[3], s[4]))
        if s[2] == "并行重叠":
            both.append((s[0], s[1], s[3], s[4]))

    # 空档：两侧都没有记录且超过 gap 分钟的区间（用相邻有效记录的间隔判断）
    from datetime import datetime

    def dt(k):
        return datetime.strptime(k, "%Y-%m-%d %H:%M")

    gaps = []
    for x, y in zip(keys, keys[1:]):
        d = (dt(y) - dt(x)).total_seconds() / 60.0
        if d > gap_min:
            gaps.append((x, y, int(d), len(ma.get(x, [])) + len(mb.get(x, [])),
                         len(ma.get(y, [])) + len(mb.get(y, []))))

    print("\n" + "-" * 72)
    print("空档（相邻有记录的分钟相隔 > %d 分钟）" % gap_min)
    print("-" * 72)
    if not gaps:
        print("  无")
    for g in gaps:
        print("  %s → %s  间隔 %d 分钟（起点两侧共 %d 条，终点共 %d 条）" % g)

    print("\n" + "-" * 72)
    print("结论提示")
    print("-" * 72)
    if both:
        print("  ⚠ 有 %d 段「并行重叠」—— 同一时段两台**各写各的**（内容不同）⇒ 主备已分裂（脑裂）"
              % len(both))
        for b in both[:6]:
            print("      %s ~ %s（%s %d 条 / %s %d 条）" % (b[0], b[1], la, b[2], lb, b[3]))
        if len(both) > 6:
            print("      … 另有 %d 段" % (len(both) - 6))
    else:
        print("  没有「并行重叠」—— 两侧要么不重叠（切换后各写一段），要么重叠部分是 basebackup 带来的同源历史。")
    print("  注：「同源重叠」= 两侧记录内容一致（备库拷贝的历史），**不是**脑裂；只有「并行重叠」才是。")
    if A and B:
        print("  起点：%s %s / %s %s%s"
              % (la, A[0][0], lb, B[0][0], "（相同，说明备库由 basebackup 建出）"
                 if A[0][0] == B[0][0] else ""))
        print("  终点：%s %s / %s %s" % (la, A[-1][0], lb, B[-1][0]))
        print("  ⇒ 取证必须两台都取；以当前主库为主，另一台作旁证（§35.2）。")
    if gaps:
        print("  空档要单独解释：可能是真没操作，也可能是**写被同步复制卡住**（§35.3）——")
        print("  判据：同一空档内若业务侧有写请求失败，则不是「没人操作」。")
    print()


if __name__ == "__main__":
    main()
