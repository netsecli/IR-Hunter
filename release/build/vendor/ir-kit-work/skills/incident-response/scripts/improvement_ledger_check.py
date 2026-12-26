# -*- coding: utf-8 -*-
"""改进项闭环追踪台账校验（P4 · 由 H-49 调用）。

★ 与 `prework_gate.py --workledger` **同构但分母不同**：
   - `work-ledger.tsv` 分母 = 现场做过并得出结论的工作单元；
   - 本台账分母 = 复盘产出的改进项（含「排后 / 已关闭 / 豁免」）。
   三条共同规则：① 编号连号不缺（不许删行） ② 作废只能改「豁免」并写理由
   ③ 每行必须可核对（来源 / 责任人 / 复验证据 / 验收人 / 复核日期）。
★ 只校验「字段与证据在位」，**不替人判断改进项是否真的做完**。
   「已关闭」必须挂真实存在的复验证据；「豁免」必须写清环境与授权理由。

用法：
  python scripts/improvement_ledger_check.py --check
  python scripts/improvement_ledger_check.py --selftest
  python scripts/improvement_ledger_check.py --ledger <path>

# 版本：v2.9.202
"""
import datetime
import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)                       # .../skills/incident-response
DEFAULT_LEDGER = os.path.join(BASE, "templates", "improvement-ledger-sample.tsv")

COLS = ("id", "source", "item", "owner", "status", "verify",
        "acceptor", "reviewed", "note")
STATUSES = (u"待办", u"进行中", u"待验证", u"已关闭", u"豁免")
NON_HUMAN = (u"专家包", u"AI", u"自动", u"工具", u"脚本")
MAX_AGE_DAYS = 180
ID_RX = re.compile(r"^IMP-(\d+)$")
DATE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")
FV_RX = re.compile(r"(?m)^### V-(\d+)")
CB_RX = re.compile(r"(?m)^\|\s*A(\d+)\s*\|")


def _numbers(path, rx):
    try:
        t = io.open(path, "r", encoding="utf-8").read()
    except Exception:
        return None
    return set(int(x) for x in rx.findall(t))


def judge_ledger(text, base, today, fv_nums=None, cb_nums=None):
    """纯函数：返回 (ok, 结论)。三个「读不到」一律按假零 FAIL，不静默放行。"""
    if fv_nums is None:
        fv_nums = _numbers(os.path.join(base, "references", "field-verified-baseline.md"), FV_RX)
    if cb_nums is None:
        cb_nums = _numbers(os.path.join(base, "references", "capability-boundaries.md"), CB_RX)
    if fv_nums is None or cb_nums is None or not fv_nums or not cb_nums:
        return False, "IL-00 判据产物读不到/为空 ⇒ 按假零 FAIL"

    raw = (text or u"").lstrip(u"\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = [l for l in raw.split("\n") if l.strip() and not l.lstrip().startswith("#")]
    if not lines:
        return False, "IL-01 台账为空 ⇒ 按假零 FAIL"
    header = [x.strip() for x in lines[0].split("\t")]
    if header != list(COLS):
        return False, "IL-01 表头列不符：%s" % header
    rows = lines[1:]
    if not rows:
        return False, "IL-01 只有表头无数据 ⇒ 按假零 FAIL"

    errs, nums = [], []
    for i, line in enumerate(rows, 2):
        f = line.split("\t")
        if len(f) != len(COLS):
            errs.append("IL-01 第%d行 %d 列（应 9 列）" % (i, len(f)))
            continue
        d = dict(zip(COLS, [x.strip() for x in f]))

        # IL-02 编号
        m = ID_RX.match(d["id"])
        if not m:
            errs.append("IL-02 第%d行 编号非法 %r" % (i, d["id"]))
        else:
            nums.append(int(m.group(1)))

        # IL-08 来源：V-/A 号用包内真值核对；R:P<n> 是包外复盘报告条目，由人按 note 核对
        src = d["source"]
        if not src:
            errs.append("IL-08 第%d行 source 空" % i)
        elif re.match(r"^V-\d+$", src):
            if int(src[2:]) not in fv_nums:
                errs.append("IL-08 第%d行 V 号悬空 %s" % (i, src))
        elif re.match(r"^A\d+$", src):
            if int(src[1:]) not in cb_nums:
                errs.append("IL-08 第%d行 A 号悬空 %s" % (i, src))
        elif re.match(r"^R:P\d+$", src):
            pass
        else:
            errs.append("IL-08 第%d行 source 格式不认 %r" % (i, src))

        # IL-06 责任主体与验收人必须是人（P10 角色错位硬约束）
        for k in ("owner", "acceptor"):
            v = d[k]
            if not v:
                errs.append("IL-06 第%d行 %s 空" % (i, k))
            elif any(x in v for x in NON_HUMAN):
                errs.append("IL-06 第%d行 %s 不是人：%r" % (i, k, v))

        # IL-03/04/05 状态与证据
        st = d["status"]
        if st not in STATUSES:
            errs.append("IL-03 第%d行 状态非法 %r" % (i, st))
        if st == u"已关闭":
            paths = [p.strip() for p in d["verify"].split(";") if p.strip()]
            if not paths:
                errs.append("IL-04 第%d行 已关闭无复验证据" % i)
            for p in paths:
                if not os.path.isfile(os.path.join(base, p)):
                    errs.append("IL-04 第%d行 复验证据不存在 %s" % (i, p))
        if st == u"豁免" and len(d["note"]) < 8:
            errs.append("IL-05 第%d行 豁免未写理由" % i)

        # IL-07 复核日期：新鲜度门禁（参照 H-40 生成物新鲜度）
        rv = d["reviewed"]
        if not DATE_RX.match(rv):
            errs.append("IL-07 第%d行 复核日期格式 %r" % (i, rv))
        else:
            try:
                dt = datetime.date(*[int(x) for x in rv.split("-")])
            except ValueError:
                errs.append("IL-07 第%d行 复核日期非法 %r" % (i, rv))
            else:
                if (today - dt).days > MAX_AGE_DAYS:
                    errs.append("IL-07 第%d行 复核逾期 %s（>%d 天）" % (i, rv, MAX_AGE_DAYS))
                if (today - dt).days < -1:
                    errs.append("IL-07 第%d行 复核日期在未来 %s" % (i, rv))

    if nums:
        dup = len(nums) - len(set(nums))
        if dup:
            errs.append("IL-02 重复编号 %d 个" % dup)
        miss = [n for n in range(1, max(nums) + 1) if n not in nums]
        if miss:
            errs.append("IL-02 编号缺号 %s（不许删行；作废请改豁免并写理由）"
                        % ",".join("IMP-%d" % n for n in miss[:8]))
    if errs:
        return False, u"；".join(errs[:6]) + (u"…共 %d 条" % len(errs) if len(errs) > 6 else u"")
    n_closed = sum(1 for l in rows if len(l.split("\t")) == 9
                   and l.split("\t")[4].strip() == u"已关闭")
    return True, (u"IL-01~08 通过：%d 行改进项，IMP-1~IMP-%d 连号，%d 行已关闭均带真实复验证据"
                  % (len(rows), max(nums), n_closed))


def run_check(path, today=None):
    today = today or datetime.date.today()
    try:
        t = io.open(path, "r", encoding="utf-8", newline="").read()
    except Exception as e:
        print("[FAIL] 台账读不到：%s ⇒ 按假零处理" % e)
        return 1
    ok, msg = judge_ledger(t, BASE, today)
    print("[%s] %s" % ("PASS" if ok else "FAIL", msg))
    return 0 if ok else 1


def selftest():
    day = datetime.date(2026, 11, 4)
    fv, cb = {1086, 1084}, {518, 517}
    H = u"\t".join(COLS)
    r1 = u"\t".join((u"IMP-1", u"V-1086", u"补一条判据", u"张三", u"已关闭",
                     u"templates/handling-plan-template.md", u"李四", u"2026-11-04", u""))
    r2 = u"\t".join((u"IMP-2", u"R:P9", u"无环境排后", u"王五", u"豁免",
                     u"-", u"李四", u"2026-11-04", u"伙伴确认没有环境，资产到位前不评估"))
    good = u"\n".join((H, r1, r2))

    def J(t):
        return judge_ledger(t, BASE, day, fv, cb)[0]

    cases = [
        (u"合规台账", J(good), True),
        (u"空台账（假零）", J(u""), False),
        (u"只有表头", J(H), False),
        (u"缺号（删了 IMP-1）", J(u"\n".join((H, r2))), False),
        (u"重复编号", J(u"\n".join((H, r1, r1))), False),
        (u"已关闭无证据", J(good.replace(u"templates/handling-plan-template.md", u"")), False),
        (u"已关闭假路径", J(good.replace(u"templates/handling-plan-template.md",
                                     u"templates/根本不存在的文件.md")), False),
        (u"状态非法", J(good.replace(u"已关闭", u"搞定")), False),
        (u"豁免无理由", J(good.replace(u"伙伴确认没有环境，资产到位前不评估", u"无")), False),
        (u"责任主体写成工具", J(good.replace(u"张三", u"专家包自动")), False),
        (u"复核逾期", J(good.replace(u"2026-11-04", u"2020-01-01")), False),
        (u"V 号悬空", J(good.replace(u"V-1086", u"V-999999")), False),
        (u"BOM + CRLF 仍通过", J(u"\ufeff" + good.replace(u"\n", u"\r\n")), True),
        (u"表头缺列", J(good.replace(u"id\tsource", u"id")), False),
        (u"判据产物读不到（假零）",
         judge_ledger(good, BASE, day, set(), cb)[0], False),
    ]
    bad = [(n, g, w) for n, g, w in cases if g != w]
    for n, g, w in cases:
        print("  [%s] %-24s 期望 %-5s 实际 %-5s" %
              ("OK" if g == w else "XX", n, w, g))
    print(u"■ 改进项台账自证：%d 例%s" %
          (len(cases), u"全部通过" if not bad else u"失败 %d 例 %s" % (len(bad), bad[:3])))
    return 0 if not bad else 1


def main():
    a = sys.argv[1:]
    if "--selftest" in a:
        return selftest()
    path = DEFAULT_LEDGER
    if "--ledger" in a:
        k = a.index("--ledger")
        if k + 1 >= len(a):
            print("[FAIL] --ledger 缺路径")
            return 1
        path = a[k + 1]
    return run_check(path)


if __name__ == "__main__":
    sys.exit(main())
