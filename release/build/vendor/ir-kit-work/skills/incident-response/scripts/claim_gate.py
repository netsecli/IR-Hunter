# -*- coding: utf-8 -*-
"""claim_gate.py -- 编号与内容的对应关系门禁（v2.9.91）。

■ 为什么还要这一层
  `--sediment` 只证明「这个编号在结论库 / 执行手册 / 索引三层都出现了」，
  `seam_check` 只证明「文档结构没坏」。两者都回答不了：
  **「V-787 这条判据的正文，说的是不是它该说的那句话」** ——
  实测踩过：V-772~775 被插到 V-771 之前（位置错，内容对），如果当时插错的是**内容**，
  三层门禁依然全绿。这一类叫「编号与内容错配」。

■ 做法（关键：断言必须写在**注册表**里，不能写在条目内部）
  条目内部写 claim ⇒ 正文被整体替换时 claim 跟着被替换 ⇒ 恒通过（自欺）。
  所以断言放 `scripts/fv-claim.tsv`：`编号 <TAB> 关键词|关键词|关键词`，
  每个关键词都**必须在该编号的正文里出现**（正文 = `### V-<n>` 到下一个 `### ` 之间，**范围严格限定**）。

  ★ 范围必须是「那一个条目」：全文 grep 就是 V-785 里那个「泛词命中」的错，
    关键词在别的条目里出现也算通过 —— 那是这条门禁最需要避免的假阳性。

■ 用法
  python scripts/claim_gate.py --check              体检（默认要求尾部 20 条都有 claim）
  python scripts/claim_gate.py --check --from 772   要求 V-772 起全部有 claim（发布前用）
  python scripts/claim_gate.py --coverage           只看覆盖率（不判失败）
  python scripts/claim_gate.py --selftest           自证：错配必须抓、合格必须放行

■ 退出码：0 通过 · 2 有错配/缺行 · 4 自证失败 · 5 参数错
"""
from __future__ import print_function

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
REF = os.path.join(os.path.dirname(HERE), "references")   # ★ 少这一层就会去 incident-response/ 找 FV
FV = os.path.join(REF, "field-verified-baseline.md")
CLAIM = os.path.join(HERE, "fv-claim.tsv")

VHEAD = re.compile(r"^### V-(\d+)(?![\d.])")
# ★ 条目边界只认 `##` / `###`：写成 `#{2,4}` 时，正文以 `#### 实测值…` 开头的条目会被判成
#   「正文 0 字符」（实测 19 条中招），据此生成的 claim 全落空。级别 ≥4 的子标题属于正文。
ANYHEAD = re.compile(r"^#{2,3}\s")


def parse_entries(text):
    """返回 {编号: 正文}。正文不含标题行本身。"""
    lines = text.split("\n")
    out = {}
    cur, buf = None, []
    for ln in lines:
        m = VHEAD.match(ln)
        if m:
            if cur is not None:
                out[cur] = "\n".join(buf)
            cur, buf = int(m.group(1)), []
            continue
        if cur is not None and ANYHEAD.match(ln):
            out[cur] = "\n".join(buf)
            cur, buf = None, []
            continue
        if cur is not None:
            buf.append(ln)
    if cur is not None:
        out[cur] = "\n".join(buf)
    return out


def load_claims(path=CLAIM):
    """返回 {编号: [关键词...]}。格式：`编号<TAB>kw1|kw2`，`#` 开头为注释。"""
    out = {}
    if not os.path.isfile(path):
        return out
    for ln in io.open(path, encoding="utf-8").read().split("\n"):
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split("\t")
        if len(parts) < 2:
            continue
        try:
            vid = int(parts[0].strip().lstrip("Vv"))
        except ValueError:
            continue
        toks = [t.strip() for t in parts[1].split("|") if t.strip()]
        out[vid] = toks
    return out


def check(entries, claims, require_from=None, tail=20, verbose=True):
    """返回 (problems, stats)。problems: (级别, 代码, 编号, 说明)。"""
    probs = []
    ids = sorted(entries)
    if not ids:
        return [("ERROR", "NO_ENTRY", 0, "没解析出任何 `### V-` 条目")], {}

    need = set(ids[-tail:]) if tail else set(ids)
    if require_from:
        need |= {i for i in ids if i >= require_from}

    for vid in sorted(need):
        if vid not in claims:
            probs.append(("ERROR", "CLAIM_MISSING", vid,
                          "V-%d 没有 claim 行（编号与内容无法断言）" % vid))

    for vid, toks in sorted(claims.items()):
        if vid not in entries:
            probs.append(("ERROR", "CLAIM_ORPHAN", vid,
                          "claim 指向不存在的条目 V-%d（编号被删或改号）" % vid))
            continue
        body = entries[vid]
        if len(toks) < 2:
            probs.append(("ERROR", "CLAIM_WEAK", vid,
                          "V-%d 的关键词只有 %d 个（至少 2 个，否则等于没约束）"
                          % (vid, len(toks))))
        for t in toks:
            if len(t) < 2:
                probs.append(("ERROR", "CLAIM_WEAK", vid,
                              "V-%d 的关键词「%s」太短（<2 字符），无判别力" % (vid, t)))
                continue
            if t in body:
                continue
            # 不在自己正文里 —— 看看是不是跑到邻居那儿去了（错配的典型形态）
            where = [j for j, b in entries.items() if j != vid and t in b]
            probs.append(("ERROR", "CLAIM_NOMATCH", vid,
                          "V-%d 正文不含关键词「%s」%s"
                          % (vid, t,
                             ("（该词出现在 V-%s 的正文里 ⇒ 疑似内容错配）"
                              % ", V-".join(str(x) for x in sorted(where)[:3]))
                             if where else "")))
        # 关键词到处都有 ⇒ 判别力弱（只提示）
        for t in toks:
            if len(t) >= 2 and sum(1 for b in entries.values() if t in b) > 3:
                probs.append(("WARN", "CLAIM_COMMON", vid,
                              "V-%d 的关键词「%s」在 3 个以上条目里都出现，判别力弱" % (vid, t)))

    stats = {"entries": len(ids), "claims": len(claims),
             "need": len(need), "tail": tail}
    return probs, stats


def report(entries, claims, require_from=None, tail=20, verbose=True):
    probs, stats = check(entries, claims, require_from, tail)
    errs = [p for p in probs if p[0] == "ERROR"]
    warns = [p for p in probs if p[0] == "WARN"]
    if verbose:
        print("=" * 78)
        print("编号 ↔ 内容 门禁 · 条目 %d · claim %d 行 · 本轮必查 %d 条（尾部 %d + from %s）"
              % (stats.get("entries", 0), stats.get("claims", 0), stats.get("need", 0),
                 tail, require_from or "-"))
        print("=" * 78)
        for lvl, code, vid, msg in probs:
            print("  %-5s %-12s V-%-5s %s" % (lvl, code, vid, msg))
        if not probs:
            print("  无错配、无缺行。")
        print("-" * 78)
        print("  覆盖率：%d / %d 条有 claim（%.0f%%）"
              % (stats.get("claims", 0), stats.get("entries", 1),
                 100.0 * stats.get("claims", 0) / max(1, stats.get("entries", 1))))
        if warns:
            print("  弱判别提示 %d 条（不阻断）" % len(warns))
    if errs:
        print("⇒ **不通过**：%d 处编号与内容无法对应（缺行 %d / 错配 %d / 过弱 %d）"
              % (len(errs),
                 sum(1 for p in errs if p[1] in ("CLAIM_MISSING", "CLAIM_ORPHAN")),
                 sum(1 for p in errs if p[1] == "CLAIM_NOMATCH"),
                 sum(1 for p in errs if p[1] == "CLAIM_WEAK")))
        return 2
    print("⇒ 通过：本轮必查条目均有 claim，且关键词都落在自己正文里")
    return 0


# ---------------------------------------------------------------- 自证
FAKE_FV = """### V-900

★★★★ **甲判据**：正文里有 alpha 与 beta 两个词。

---

### V-901

★★★★ **乙判据**：正文里有 gamma 与 epsilon。

---

### V-902

★★★★ **丙判据**：正文里有 delta 与 zeta。
"""

FAKE_OK = {900: ["alpha", "beta"], 901: ["gamma", "epsilon"], 902: ["delta", "zeta"]}
# 错配：902 的 claim 写的是别人的词（gamma/epsilon 只在 901 的正文里）
FAKE_MISMATCH = {900: ["alpha", "beta"], 901: ["gamma", "epsilon"], 902: ["gamma", "epsilon"]}
# 缺行
FAKE_MISS = {900: ["alpha", "beta"], 901: ["gamma", "epsilon"]}
# 太弱：只有一个关键词
FAKE_WEAK = {900: ["alpha"], 901: ["gamma", "epsilon"], 902: ["delta", "zeta"]}


def selftest():
    entries = parse_entries(FAKE_FV)
    ok = True

    def run(name, claims, expect):
        probs, _ = check(entries, claims, require_from=None, tail=0)
        errs = [p for p in probs if p[0] == "ERROR"]
        codes = sorted({p[1] for p in errs})
        good = (codes == expect)
        return good, codes

    cases = [
        ("合格样本（必须放行）", FAKE_OK, []),
        ("错配（词跑到邻居正文里）", FAKE_MISMATCH, ["CLAIM_NOMATCH"]),
        ("缺行", FAKE_MISS, ["CLAIM_MISSING"]),
        ("过弱（只 1 个词）", FAKE_WEAK, ["CLAIM_WEAK"]),
    ]
    print("■ 编号↔内容 自证")
    for name, claims, expect in cases:
        good, codes = run(name, claims, expect)
        ok &= good
        print("  [%s] %-22s 期望 %-16s 实际 %s"
              % ("PASS" if good else "FAIL", name,
                 expect or "无错误", codes or "无错误"))
    # 孤儿行（claim 指向不存在的编号）；其余三条必须齐全，否则会同时冒出 MISSING
    _orphan = dict(FAKE_OK)
    _orphan[999] = ["zzz"]
    probs, _ = check(entries, _orphan, tail=0)
    codes = sorted({p[1] for p in probs if p[0] == "ERROR"})
    good = codes == ["CLAIM_ORPHAN"]
    ok &= good
    print("  [%s] %-22s 期望 %-16s 实际 %s"
          % ("PASS" if good else "FAIL", "claim 指向不存在的编号",
             ["CLAIM_ORPHAN"], codes))
    print("⇒ 自证：%s" % ("全部通过 ✅" if ok else "存在失效项 ❌"))
    return 0 if ok else 4


def main(argv):
    if "--selftest" in argv:
        return selftest()
    require_from = None
    if "--from" in argv:
        k = argv.index("--from")
        if k + 1 < len(argv):
            require_from = int(argv[k + 1])
    if "--coverage" in argv:
        entries = parse_entries(io.open(FV, encoding="utf-8").read())
        claims = load_claims()
        print("条目 %d · claim %d · 覆盖率 %.0f%%"
              % (len(entries), len(claims),
                 100.0 * len(claims) / max(1, len(entries))))
        return 0
    if "--check" in argv:
        if not os.path.isfile(FV):
            print("找不到 %s" % FV)
            return 5
        entries = parse_entries(io.open(FV, encoding="utf-8").read())
        claims = load_claims()
        return report(entries, claims, require_from)
    print(__doc__)
    return 5


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
