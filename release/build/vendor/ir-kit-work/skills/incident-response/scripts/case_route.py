# -*- coding: utf-8 -*-
"""端到端 case 路由：把「现场一句话」接到判据簇、脚本链与报告闸门。

★ 为什么存在：包内有上千条判据、数十个症状入口与脚本，
  但此前没有任何一步告诉使用者「接到 case 先跑什么、按结果怎么分支」。
  本脚本不硬编码症状表 —— 直接读 `symptom-index.tsv` / `judgment-index.md` /
  `field-verified-baseline.md`，避免「同一事实抄两处」漂移。

用法：
  python scripts/case_route.py --symptom "打印驱动目录多了个 dll"
  python scripts/case_route.py --symptom S32
  python scripts/case_route.py --list
  python scripts/case_route.py --selftest        # 自证（含未知症状/悬空引用反例）

★ 纪律：**未知症状必须硬失败**，绝不静默返回「通过」或空建议（假零）。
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
REF = os.path.join(SKILL, "references")
SCR = os.path.join(SKILL, "scripts")
TPL = os.path.join(SKILL, "templates")
SY = os.path.join(REF, "symptom-index.tsv")
IDX = os.path.join(REF, "judgment-index.md")
FV = os.path.join(REF, "field-verified-baseline.md")
RUNBOOK = os.path.join(REF, "case-runbook.md")

# ★ 自证基准必须与 H-44 同源：硬编码 61 / 35 会在每次加症状后变成假 FAIL
#   （纪律 5：`--check` PASS 而 `--selftest` FAIL 是常态，因为自证里常另有硬编码基准）。
if HERE not in sys.path:
    sys.path.insert(0, HERE)
try:
    import parser_selftest as _ps       # 同目录，纯标准库，无副作用
    _KNOWN = dict((k, n) for _f, k, n in _ps.KNOWN)
except Exception:                       # pragma: no cover - 基准缺失时自证必须硬失败
    _KNOWN = {}



def read(p):
    return io.open(p, encoding="utf-8", errors="replace").read()


def symptoms():
    """返回 [(S编号, 别名列表, 判据编号列表, 检索词, 说明)]，从词典读，不硬编码。"""
    out = []
    for ln in read(SY).split("\n"):
        if not ln.strip() or ln.startswith("#"):
            continue
        p = ln.rstrip("\r").split("\t")
        if len(p) < 3 or not re.match(r"^S\d+$", p[0].strip()):
            continue
        aliases = [x.strip() for x in p[1].split("|") if x.strip()]
        vids = [x.strip() for x in p[2].split(",") if x.strip()]
        out.append((p[0].strip(), aliases, vids,
                    p[3] if len(p) > 3 else "", p[4] if len(p) > 4 else ""))
    return out


def conclusions():
    """编号 → 索引里的一句话结论（V 与 A 都认；只认 V 会把 A 号显示成「悬空」＝假零）。"""
    d = {}
    for ln in read(IDX).split("\n"):
        m = re.match(r"^\|\s*\*\*([VA]-?\d+)\*\*\s*\|\s*(.*?)\s*\|", ln)
        if m:
            d[m.group(1)] = m.group(2).replace("**", "")[:110]
    return d


def vset():
    return {int(x) for x in re.findall(r"(?m)^### V-(\d+)", read(FV))}


def aset():
    return {int(x) for x in re.findall(r"(?m)^\|\s*A(\d+)\s*\|", read(
        os.path.join(REF, "capability-boundaries.md")))}


def _minlen(s):
    """别名/查询的最短有效长度。

    ★ v2.10.88：原来一律 `len >= 3`，是照英文短词防误命中设计的。
      套到中文上**误伤了核心词** —— 「勒索」「挖矿」「爆破」「删库」全是两个字，
      带上下文说话（「中了勒索病毒」）时一个都命中不了，实测 20 句现场话术只认出 7 句。
      ⇒ 中文按 2 字（一个汉字的信息量远大于一个字母），英文与数字仍按 3 字符。
    """
    return 2 if re.search(r"[\u4e00-\u9fff]", s) else 3


def _score(row, w):
    """匹配打分：专属检索词 > 开头别名 > 一般别名；避免「目录多了」把打印驱动吸进 S06。

    ★ 实测教训：朴素 `a in w or w in a` 让「打印驱动目录多了个 dll」命中 S06（别名含「目录多了」），
      是**假阳性**。多义时不替人下结论：只返回最高分组，并在 route() 里显式标注多义。
    """
    best = 0
    for a in row[1]:
        a = a.strip().lower()
        if not a:
            continue
        # ★ v2.10.131：通配符别名 `A*B` 参与匹配（`多*账号` = 「多了」和「账号」都出现，顺序无关）。
        #   修复前被 `if "*" in a: continue` 跳过 ⇒ S09「多*账号」永不命中（B-10 实测召回 69%→100% 的关键一环）。
        #   打分 = 各段长度和 + 段数，与 judgment_search.match_symptom 的 score_len 口径一致。
        if "*" in a:
            parts = [p for p in a.split("*") if p]
            if len(parts) >= 2 and all(p in w for p in parts):
                best = max(best, sum(len(p) for p in parts) + len(parts))
            continue
        if a == w:
            best = max(best, 1000)
        elif len(a) >= _minlen(a) and a in w:
            best = max(best, len(a) * 2 + (10 if w.startswith(a) else 0))
        elif len(w) >= _minlen(w) and w in a:
            best = max(best, len(w))
    for t in row[3].split():
        t = t.strip().lower()
        if len(t) >= _minlen(t) and t in w:
            best = max(best, len(t) * 3)
    return best


def match(word):
    w = (word or "").strip().lower()
    if not w:
        return []
    rows = symptoms()
    if re.match(r"^S\d+$", word.strip()):
        return [r for r in rows if r[0].lower() == w]
    scored = [(_score(r, w), r) for r in rows]
    scored = [(s, r) for s, r in scored if s > 0]
    if not scored:
        return []
    top = max(s for s, _ in scored)
    return [r for s, r in scored if s == top]


def route(word):
    hits = match(word)
    if not hits:
        print("[FAIL] 症状词典未收录「%s」⇒ 不得据此判「无对应判据」。" % word)
        print("       改走全文检索：`python scripts/judgment_search.py \"%s\"`；" % word)
        print("       仍无结果时，按 case-runbook.md 的 N3b「零结果三问」处理，并显式标注证据缺口。")
        return 2
    cons = conclusions()
    print("=" * 78)
    print("■ case 路由 · 命中 %d 个症状入口" % len(hits))
    print("=" * 78)
    if len(hits) > 1:
        print("★ 多义：以下入口得分并列，**不替你下结论** —— 按现场语境选一个；"
              "都不贴切时走 N3b 记证据缺口，不许硬选。")
    for sid, aliases, vids, extra, note in hits:
        print("\n[%s] %s" % (sid, " / ".join(aliases[:6])))
        print("  判据簇：%s" % (", ".join(vids) if vids else "（空 ⇒ 词典需补）"))
        for v in vids:
            print("    %-9s %s" % (v, cons.get(v, "（索引里没有这句 ⇒ 悬空，须修词典）")))
        if note.strip():
            print("  边界：%s" % note.strip()[:150])
        print("  Phase 2 硬前置：证据固定（绝对不可跳）→ case-runbook.md N2")
        print("  Phase 3 零结果护栏：先问「通道开了吗 / 仪器在吗 / 锚点对吗」→ N3b")
        print("  Phase 4：python scripts/attack_path_diagram.py spec.json --out 报告.svg")
        print("           python scripts/report_gate.py 报告.docx   # 出图后必跑")
        print("  Phase 7：`prework_gate.py --entry <报告>` exit=0 才允许交付")
        print("  ★ 交付总闸：python scripts/delivery_gate.py <现场证据目录>"
              "   # 真调门禁 + 写 gate_result.json，退 0 才交付")
    print("\n★ 下一步：照 `references/case-runbook.md` 的 N0→N7 节点走，不要跳 Phase 2；"
          "报告写完自动跑交付总闸（report_to_docx.py 已硬挂）。")
    return 0


def selftest():
    ok = True
    cases = []

    def chk(name, cond):
        cases.append((name, bool(cond)))

    rows = symptoms()
    vs = vset()
    # 基准读 KNOWN（与 parser_selftest / H-44 同源），缺失即硬失败，绝不退回魔数
    _sym_want = _KNOWN.get("symptom")
    chk("词典解析到 %s 个症状入口（基准取 H-44 KNOWN，非硬编码）" % _sym_want,
        _sym_want is not None and len(rows) == _sym_want)
    allv = [v for r in rows for v in r[2]]
    chk("词典里每个 V 号都在 FV 正文里（无悬空）",
        all(int(v.replace("V-", "")) in vs for v in allv if re.match(r"^V-\d+$", v)))
    chk("已知症状可命中", len(match("打印驱动")) >= 1)
    chk("S 编号可直取", len(match("S32")) == 1)
    chk("★ 打印驱动不得吸进 S06（消歧反例）",
        [r[0] for r in match("打印驱动目录多了个 dll")] == ["S32"])
    chk("首页被改命中 S06", [r[0] for r in match("首页被改")] == ["S06"])
    aa = aset()
    chk("词典里的 A 号都在能力表里（无悬空）",
        all(int(a[1:]) in aa for r in rows for a in r[2] if re.match(r"^A\d+$", a)))
    chk("未知症状必须不匹配（不得静默通过）", len(match("绝不可能存在的症状XYZ")) == 0)
    chk("空输入不匹配", len(match("")) == 0)

    # runbook 结构：每个节点都必须有 V 号或脚本引用（禁枚举式裸条目）
    rb = read(RUNBOOK)
    nodes = re.split(r"(?m)^### N", rb)[1:]
    chk("runbook 至少 8 个节点", len(nodes) >= 8)
    bad_nodes = [i for i, n in enumerate(nodes)
                 if not re.search(r"V-\d+|scripts/[\w.-]+\.py|templates/[\w.-]+\.md", n)]
    chk("每个节点都有判据号或脚本引用（无裸条目）", not bad_nodes)
    rbv = [int(x) for x in re.findall(r"V-(\d+)", rb)]
    chk("runbook 引用的 V 号全部存在", all(v in vs for v in rbv))
    scr_refs = set(re.findall(r"scripts/([\w.-]+\.py)", rb))
    tpl_refs = set(re.findall(r"templates/([\w.-]+\.md)", rb))
    ref_refs = set(re.findall(r"references/([\w.-]+\.md)", rb))
    miss = [f for f in scr_refs if not os.path.isfile(os.path.join(SCR, f))]
    miss += [f for f in tpl_refs if not os.path.isfile(os.path.join(TPL, f))]
    miss += [f for f in ref_refs if not os.path.isfile(os.path.join(REF, f))]
    chk("runbook 引用的脚本/模板/文档全部存在（无悬空）", not miss)

    for name, cond in cases:
        print("  [%s] %s" % ("PASS" if cond else "FAIL", name))
        ok = ok and cond
    if miss:
        print("  悬空引用：%s" % ", ".join(sorted(miss)[:8]))
    print("⇒ case_route 自证：%s（%d 例）" % ("全部通过 ✅" if ok else "未通过 ❌", len(cases)))
    return 0 if ok else 1


def main(argv):
    if "--selftest" in argv:
        return selftest()
    if "--list" in argv:
        for sid, aliases, vids, extra, note in symptoms():
            print("%-5s %-3d 别名 / %-3d 判据  %s" %
                  (sid, len(aliases), len(vids), " / ".join(aliases[:3])))
        return 0
    if "--symptom" in argv:
        i = argv.index("--symptom")
        if i + 1 >= len(argv):
            print("[FAIL] --symptom 缺参数 ⇒ 按假零处理，不放行")
            return 2
        return route(argv[i + 1])
    print(__doc__)
    return 5


if __name__ == "__main__":
    sys.exit(main(sys.argv))
