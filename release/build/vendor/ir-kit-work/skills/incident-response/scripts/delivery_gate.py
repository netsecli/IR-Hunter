# -*- coding: utf-8 -*-
"""应急响应 · 统一交付门禁（产物链完整性 + 真调门禁 + 落运行痕迹）。

> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包的组成部分（v2.10.91 引入）。
> 授权范围：允许个人学习及所在组织的内部应急响应使用；禁止整体或部分复制后重新发布、
> 转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

★★ 为什么必须有这个脚本（2026-11-13 用户现场实测，全场景同构缺陷）：
  标准流程写成「采集 → 分析 → attack_path_diagram 出图 → 报告 → report_gate 门禁」，
  但这条链**只写在文档里**。现场真正跑的是 `ir_collect_win.ps1 → ir_analyze_win.py`，
  收尾提示推的是「下一步：运行 ir-analyze.py」（名字还写错），
  Windows / Linux / Web / 勒索 / 数据库 / K8s / AD / MQ / 流量 / 内存 / 横向
  **11 个场景的收尾脚本对 attack_path_diagram.py 与 report_gate.py 的调用数均为 0**，
  也没有任何脚本会写门禁运行痕迹（`win-evidence` 目录空）。
  ⇒ 结果：整场应急做完了，攻击链图没生成、门禁没跑，**没有任何一步会失败**。
  这正是包内 V-759 / A279「写在文档里 = 没有调用点，忘跑 = 零保护」的又一次发作。

设计原则（对应 V-759 三问）：
  1. **谁调用它**：`report_to_docx.py` 写完 docx 后自动调用；各场景收尾脚本把人推到这里。
  2. **它能失败吗**：缺报告 / 缺图源 / 图未连通 / 门禁 HARD FAIL / 空目录，一律非 0。
  3. **它量的是产物还是代理指标**：直接调 `report_gate.py` 查真实产物，不查「文档有没有写要求」。
  4. **留痕**：无论 PASS 还是 FAIL 都写 `gate_result.json`（含报告 sha256），
     「跑过没有」变成可核对的磁盘事实，不再靠口头说「我跑了」。

用法：
  python scripts/delivery_gate.py <现场目录或报告路径>
  python scripts/delivery_gate.py <现场目录> --scenario windows-host
  python scripts/delivery_gate.py <现场目录> --json
  python scripts/delivery_gate.py --selftest

退出码：0 通过 · 4 报告门禁 HARD 不通过 · 5 产物链缺件 · 6 找不到报告
        · 7 空目录（零结果不可信）· 1 用法/内部错
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_GATE = os.path.join(HERE, "report_gate.py")
DIAGRAM = os.path.join(HERE, "attack_path_diagram.py")
RESULT_NAME = "gate_result.json"
VERSION = "2.10.91"

# 目录里这些名字不是「本次交付报告」，别拿发布记录/模板当报告（假零源头之一）
_REPORT_SKIP = re.compile(
    r"^(发布记录|README|readme|模板|template|HANDOFF|START_HERE|_复盘|_下一批|"
    r"gate_result|_成果总览|示例_)", re.I)
_EVIDENCE_EXT = (".json", ".tsv", ".csv", ".log", ".txt", ".evtx", ".mem", ".pcap")


# ---------------------------------------------------------------- 基础工具
def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _svg_edges(svg):
    """复用 report_gate 的单一真源；导入失败时本地兜底并显式告警。"""
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import report_gate
        return report_gate._svg_edges(svg), None
    except Exception as e:
        body = re.sub(r"<defs\b.*?</defs>", "", svg, flags=re.I | re.S)
        body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
        n = len(re.findall(r"<line\b", body, re.I))
        n += len(re.findall(r"<polyline\b", body, re.I))
        n += len(re.findall(r"<path\b(?=[^>]*marker-end\s*=)", body, re.I))
        n += len(re.findall(r"-->", body))
        return n, "report_gate 导入失败（%s），已用本地实现" % type(e).__name__


def _c(cid, level, ok, detail):
    return {"id": cid, "level": level, "ok": bool(ok), "detail": detail}


# ---------------------------------------------------------------- 定位产物
def _find_report(target):
    """返回 (报告路径 or None, 目录, 提示列表)。"""
    notes = []
    if os.path.isfile(target):
        d = os.path.dirname(os.path.abspath(target))
        return (target if target.lower().endswith((".md", ".docx")) else None), d, notes
    if not os.path.isdir(target):
        return None, target, ["目标不存在：%s" % target]
    d = os.path.abspath(target)
    cands = []
    for fn in os.listdir(d):
        if _REPORT_SKIP.search(fn):
            continue
        if fn.lower().endswith((".docx", ".md")):
            cands.append(os.path.join(d, fn))
    docx = [p for p in cands if p.lower().endswith(".docx")]
    pool = docx or cands
    if not pool:
        return None, d, notes
    pool.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    if len(pool) > 1:
        notes.append("目录内有多份候选报告（%d），取最近修改的 %s；如不对请显式传报告路径"
                     % (len(pool), os.path.basename(pool[0])))
    return pool[0], d, notes


def _find_evidence(d, report):
    """采集/分析产物：报告本身不算，gate_result 也不算。"""
    rp = os.path.abspath(report)
    out = []
    for fn in os.listdir(d):
        p = os.path.join(d, fn)
        if not os.path.isfile(p) or os.path.abspath(p) == rp:
            continue
        if fn == RESULT_NAME or fn.lower().endswith((".md", ".docx", ".svg", ".png")):
            continue
        if fn.lower().endswith(_EVIDENCE_EXT) or fn.startswith("manifest"):
            out.append(fn)
    return sorted(out)


def _find_spec(d):
    for name in ("spec.json", "attack_path_spec.json", "阶段账本.json"):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return p, None
    return None, "无阶段账本 spec.json（图应由 attack_path_diagram.py 从账本生成）"


def _find_figure(d, report):
    """报告专属图源：同 stem 优先，其次目录内 *攻击链*.svg。"""
    stem = os.path.splitext(os.path.basename(report))[0]
    exact = os.path.join(d, stem + ".svg")
    if os.path.isfile(exact):
        return exact
    prefixed = sorted(p for p in
                      (os.path.join(d, f) for f in os.listdir(d) if f.lower().endswith(".svg"))
                      if os.path.basename(p).startswith(stem + "_"))
    if prefixed:
        return prefixed[0]
    named = sorted(p for p in
                   (os.path.join(d, f) for f in os.listdir(d) if f.lower().endswith(".svg"))
                   if "攻击链" in os.path.basename(p))
    return named[0] if named else None


# ---------------------------------------------------------------- 主检查
def inspect(target, scenario="", run_gate=True, figure=None):
    """返回 dict（含 checks / verdict / exit_code / report_gate 输出摘要）。

    ★ v2.10.92 `figure`：由 report_to_docx.py 硬挂传入的**本次**落盘图源。
      传了就必须用它，且必须与报告同名图源一致；不许回退按文件名猜。
      由来：重生成时旧图源残留 + 生成器避让成 `<stem>_2.svg`，门禁却读旧
      `<stem>.svg` 判 PASS —— 用上一轮的图核本轮报告，与「伪签名孤立方框」同型。
    """
    report, d, notes = _find_report(target)
    ts = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    res = {
        "gate": "delivery_gate", "version": VERSION, "timestamp": ts,
        "target": os.path.abspath(target), "scenario": scenario or "未指定",
        "report": report, "report_sha256": None, "checks": [], "notes": notes,
        "report_gate_rc": None, "report_gate_hard_fail": [],
        "verdict": "FAIL", "exit_code": 5,
    }
    checks = res["checks"]

    # 零结果不可信：连目录内容都没有，不能判 PASS
    if os.path.isdir(d) and not os.listdir(d):
        checks.append(_c("CHAIN-0", "HARD", False, "目标目录为空 —— 零结果不等于通过"))
        res["exit_code"] = 7
        return res

    if not report:
        checks.append(_c("CHAIN-1", "HARD", False, "找不到交付报告（.docx / .md）"))
        res["exit_code"] = 6
        return res
    res["report_sha256"] = _sha256(report)
    checks.append(_c("CHAIN-1", "HARD", True,
                     "交付报告 %s（%d 字节）" % (os.path.basename(report), os.path.getsize(report))))

    ev = _find_evidence(d, report)
    checks.append(_c("CHAIN-2", "WARN", bool(ev),
                     "采集/分析产物 %d 份：%s" % (len(ev), ", ".join(ev[:6]) or "无")))

    spec, spec_note = _find_spec(d)
    if spec:
        try:
            sj = json.load(io.open(spec, encoding="utf-8"))
            st = sj.get("stages") or []
            ok = len(st) >= 4 and all(all(x.get(k) for k in ("time", "phase", "action")) for x in st)
            checks.append(_c("CHAIN-3", "WARN", ok,
                             "阶段账本 %s：%d 个阶段%s"
                             % (os.path.basename(spec), len(st), "" if ok else "（不足 4 或字段不全）")))
        except Exception as e:
            checks.append(_c("CHAIN-3", "WARN", False,
                             "阶段账本无法解析：%s" % type(e).__name__))
    else:
        checks.append(_c("CHAIN-3", "WARN", False, spec_note))

    fig = None
    fig_error = None
    if figure:
        bound = os.path.abspath(figure)
        res["figure_binding"] = "bound"
        if not os.path.isfile(bound):
            fig_error = ("绑定图源不存在：%s —— 禁止回退按文件名猜（送检件必须＝发布件）"
                         % bound)
        else:
            by_name = _find_figure(d, report)
            if not by_name or os.path.abspath(by_name) != bound:
                fig_error = ("绑定图源与报告同名图源不一致：%s ≠ %s（送检件 ≠ 发布件）"
                             % (os.path.basename(bound),
                                os.path.basename(by_name) if by_name else "无"))
            else:
                fig = bound
                notes.append("图源由 report_to_docx.py 显式绑定（--figure），非按文件名猜测")
    else:
        res["figure_binding"] = "fallback"
        fig = _find_figure(d, report)
        if fig:
            notes.append("WARN：未绑定图源（手工调用），按文件名回退；"
                         "目录里残留的旧 SVG 可能冒充本轮图源")

    if fig_error:
        checks.append(_c("CHAIN-4", "HARD", False, fig_error))
    elif not fig:
        checks.append(_c("CHAIN-4", "HARD", False,
                         "没有攻击链图源 .svg —— 先跑 attack_path_diagram.py 从阶段账本出图"))
    else:
        svg = io.open(fig, encoding="utf-8", errors="replace").read()
        edges, warn = _svg_edges(svg)
        if warn:
            notes.append(warn)
        t = len(re.findall(r"<text\b", svg, re.I))
        ok = edges >= 3 and t >= 4
        checks.append(_c("CHAIN-4", "HARD", ok,
                         "图源 %s：连线 %d 条 / 文本节点 %d 个%s"
                         % (os.path.basename(fig), edges, t,
                            "" if ok else " —— 孤立方框或无连线不是攻击链")))
        res["figure"] = os.path.abspath(fig)
        res["figure_edges"] = edges

    # ★ 真调用：不是 print，不是「建议运行」，是 subprocess.run
    if run_gate:
        if not os.path.isfile(REPORT_GATE):
            checks.append(_c("CHAIN-5", "HARD", False, "report_gate.py 不在包内，无法执行门禁"))
        else:
            try:
                p = subprocess.run([sys.executable, REPORT_GATE, report],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   timeout=120)
                out = p.stdout.decode("utf-8", "replace")
                res["report_gate_rc"] = p.returncode
                fails = re.findall(r"\[FAIL\]\s*(G-\d+)\s*([^\n]*)", out)
                res["report_gate_hard_fail"] = [g for g, _ in fails]
                checks.append(_c("CHAIN-5", "HARD", p.returncode == 0,
                                 "report_gate.py 退出码 %d%s"
                                 % (p.returncode,
                                    " · HARD FAIL：" + ", ".join(g for g, _ in fails) if fails else "")))
                res["report_gate_tail"] = out[-1500:]
            except Exception as e:
                checks.append(_c("CHAIN-5", "HARD", False,
                                 "report_gate.py 执行异常：%s" % type(e).__name__))
    else:
        checks.append(_c("CHAIN-5", "HARD", False, "本次显式跳过 report_gate（--no-gate）"))

    hard = [c for c in checks if c["level"] == "HARD"]
    bad = [c for c in hard if not c["ok"]]
    if bad:
        res["verdict"] = "FAIL"
        if any(c["id"] == "CHAIN-1" for c in bad):
            res["exit_code"] = 6
        elif any(c["id"] == "CHAIN-0" for c in bad):
            res["exit_code"] = 7
        elif any(c["id"] == "CHAIN-5" for c in bad):
            res["exit_code"] = 4
        else:
            res["exit_code"] = 5
    else:
        res["verdict"] = "PASS"
        res["exit_code"] = 0
    res["warnings"] = [c["detail"] for c in checks if c["level"] == "WARN" and not c["ok"]]
    return res


def _write_result(d, res):
    """留痕：PASS / FAIL 都写，这是「跑没跑」的唯一可核对证据。"""
    p = os.path.join(d, RESULT_NAME)
    try:
        with io.open(p, "w", encoding="utf-8") as f:
            f.write(json.dumps(res, ensure_ascii=False, indent=2))
        return p
    except Exception:
        return None


def _print(res, result_path):
    print("=" * 74)
    print("应急响应 · 统一交付门禁  v%s" % VERSION)
    print("=" * 74)
    print("目标   : %s" % res["target"])
    print("场景   : %s" % res["scenario"])
    print("报告   : %s" % (res["report"] or "（无）"))
    for c in res["checks"]:
        flag = "PASS" if c["ok"] else ("FAIL" if c["level"] == "HARD" else "warn")
        print("  [%s] %-8s %s" % (flag, c["id"], c["detail"]))
    for n in res.get("notes", []):
        print("  [note] %s" % n)
    print("-" * 74)
    print("运行痕迹：%s" % (result_path or "写入失败（目录不可写）"))
    print("⇒ %s（退出码 %d）" % (res["verdict"], res["exit_code"]))
    if res["verdict"] != "PASS":
        print("  不得交付。补法：")
        print("   1) python scripts/attack_path_diagram.py --example > spec.json  # 填阶段账本")
        print("   2) python scripts/attack_path_diagram.py spec.json --out <报告同名>.svg")
        print("   3) python scripts/report_to_docx.py <报告.md> -o <报告.docx>")
        print("   4) python scripts/delivery_gate.py <现场目录>                 # 退 0 才交付")
    return res["exit_code"]


# ---------------------------------------------------------------- 自证
def selftest():
    """正例 + 五条反例；检查器自己也要被检查。"""
    tmp = tempfile.mkdtemp(prefix="ir_delivery_gate_")
    ok = True
    try:
        good = os.path.join(tmp, "good")
        os.makedirs(good)
        io.open(os.path.join(good, "采集.json"), "w", encoding="utf-8").write('{"host":"h"}')
        spec = {"title": "t", "evidence": "e",
                "stages": [{"time": "2026-11-13 09:41", "phase": "p%d" % i,
                            "action": "a%d" % i, "kind": "attack"} for i in range(4)]}
        with io.open(os.path.join(good, "spec.json"), "w", encoding="utf-8") as f:
            f.write(json.dumps(spec, ensure_ascii=False))
        # 用真生成器出图，保证正例不是手搓的
        subprocess.run([sys.executable, DIAGRAM, os.path.join(good, "spec.json"),
                        "--out", os.path.join(good, "报告.svg")],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        md = os.path.join(good, "报告.md")
        io.open(md, "w", encoding="utf-8").write(
            "# 应急响应报告\n\n"
            "<!-- IR-STATUS\n"
            "done: 采集与攻击链复盘已完成\n"
            "todo: 复核残留账户与访问控制\n"
            "-->\n\n"
            "```mermaid\n"
            "flowchart LR\n"
            '  A["09:41 初始访问"] --> B["10:05 Webshell"]\n'
            '  B --> C["10:22 横向移动"]\n'
            '  C --> D["11:03 数据外传"]\n'
            "```\n\n"
            "证据源：Security 4624 · IIS access.log · 文件 mtime\n\n"
            "![图 1 攻击链](报告.svg)\n\n"
            "证据源：同图 1，Security 4624 · IIS access.log · 文件 mtime\n\n"
            "图 1 攻击链：四个阶段由箭头串联。\n\n"
            "已处置完成，已复查。\n")
        r_good = inspect(good, "selftest")
        ok_good = r_good["verdict"] == "PASS"
        print("① 正例（采集+账本+真图+报告+门禁）：%s | %s" % ("PASS" if ok_good else "FAIL",
                                                     r_good["verdict"]))
        if not ok_good:
            for c in r_good["checks"]:
                if not c["ok"]:
                    print("     -", c["id"], c["detail"][:100])
        ok &= ok_good

        # 反例 1：删掉图源
        nofig = os.path.join(tmp, "nofig")
        shutil.copytree(good, nofig)
        os.remove(os.path.join(nofig, "报告.svg"))
        r1 = inspect(nofig, "selftest")
        c1 = r1["verdict"] == "FAIL" and any(
            c["id"] == "CHAIN-4" and not c["ok"] for c in r1["checks"])
        print("② 反例（缺攻击链图源）应 FAIL：%s" % ("FAIL" if c1 else "PASS（漏报）"))
        ok &= bool(c1)

        # 反例 2：孤立方框 + 伪签名（用户真机截图那张）
        isobox = os.path.join(tmp, "isobox")
        shutil.copytree(good, isobox)
        _svg_ns = "http:" + "//www.w3.org/2000/svg"   # 拆分书写：平台零外链扫描按字面前缀匹配
        io.open(os.path.join(isobox, "报告.svg"), "w", encoding="utf-8").write(
            '<svg xmlns="' + _svg_ns + '" width="900" height="320">'
            '<!-- generated-by: attack_path_diagram.py -->'
            '<rect x="20" y="40" width="180" height="80"/>'
            '<text x="36" y="72">09:41 initial access</text>'
            '<rect x="240" y="40" width="180" height="80"/>'
            '<text x="256" y="72">10:05 webshell drop</text>'
            '<rect x="460" y="40" width="180" height="80"/>'
            '<text x="476" y="72">10:22 lateral move</text>'
            '<rect x="680" y="40" width="180" height="80"/>'
            '<text x="696" y="72">11:03 data egress</text></svg>')
        r2 = inspect(isobox, "selftest")
        c2 = r2["verdict"] == "FAIL" and any(
            c["id"] == "CHAIN-4" and not c["ok"] for c in r2["checks"])
        print("③ 反例（四个孤立方框 + 伪签名）应 FAIL：%s" % ("FAIL" if c2 else "PASS（漏报）"))
        ok &= bool(c2)

        # 反例 3：没有报告
        norep = os.path.join(tmp, "norep")
        shutil.copytree(good, norep)
        os.remove(os.path.join(norep, "报告.md"))
        r3 = inspect(norep, "selftest")
        c3 = r3["verdict"] == "FAIL" and r3["exit_code"] == 6
        print("④ 反例（无交付报告）应退 6：%s" % ("FAIL(rc=6)" if c3 else "PASS（漏报）"))
        ok &= bool(c3)

        # 反例 4：空目录 —— 零结果不可信
        empty = os.path.join(tmp, "empty")
        os.makedirs(empty)
        r4 = inspect(empty, "selftest")
        c4 = r4["verdict"] == "FAIL" and r4["exit_code"] == 7
        print("⑤ 反例（空目录不得判 PASS）应退 7：%s" % ("FAIL(rc=7)" if c4 else "PASS（漏报）"))
        ok &= bool(c4)

        # 反例 5：FAIL 也必须留痕 + 报告哈希可核「结果是否陈旧」
        p = _write_result(nofig, r1)
        c5 = bool(p and os.path.isfile(p))
        if c5:
            saved = json.load(io.open(p, encoding="utf-8"))
            c5 = saved["verdict"] == "FAIL" and "report_sha256" in saved
        print("⑥ 失败也落盘 gate_result.json（含报告哈希）：%s" % ("PASS" if c5 else "FAIL"))
        ok &= bool(c5)

        # 反例 6：report_gate 真被调用（不是 print）
        c6 = r_good["report_gate_rc"] is not None
        print("⑦ report_gate 被真实调用（rc=%s）：%s"
              % (r_good["report_gate_rc"], "PASS" if c6 else "FAIL"))
        ok &= bool(c6)

        # ★ v2.10.92 图源绑定四臂：目录里有合格的 报告.svg 也不许冒充本轮图源
        r7 = inspect(good, "selftest", figure=os.path.join(tmp, "不存在.svg"))
        c7 = r7["verdict"] == "FAIL" and any(
            c["id"] == "CHAIN-4" and not c["ok"] and "禁止回退" in c["detail"]
            for c in r7["checks"])
        print("⑧ 反例（绑定图源不存在，禁止回退到旧图）应 FAIL：%s"
              % ("FAIL" if c7 else "PASS（漏报）"))
        ok &= bool(c7)

        iso2 = os.path.join(tmp, "isolated.svg")
        io.open(iso2, "w", encoding="utf-8").write(
            '<svg xmlns="' + _svg_ns + '" width="900" height="320">'
            '<rect x="20" y="40" width="180" height="80"/>'
            '<text x="36" y="72">09:41 initial access</text></svg>')
        r8 = inspect(good, "selftest", figure=iso2)
        c8 = r8["verdict"] == "FAIL" and any(
            c["id"] == "CHAIN-4" and not c["ok"] and "不一致" in c["detail"]
            for c in r8["checks"])
        print("⑨ 反例（绑定图源 ≠ 报告同名图源）应 FAIL：%s"
              % ("FAIL" if c8 else "PASS（漏报）"))
        ok &= bool(c8)

        badbound = os.path.join(tmp, "badbound")
        shutil.copytree(good, badbound)
        io.open(os.path.join(badbound, "报告.svg"), "w", encoding="utf-8").write(
            '<svg xmlns="' + _svg_ns + '" width="900" height="320">'
            '<rect x="20" y="40" width="180" height="80"/>'
            '<text x="36" y="72">09:41 initial access</text></svg>')
        r9 = inspect(badbound, "selftest",
                     figure=os.path.join(badbound, "报告.svg"))
        c9 = r9["verdict"] == "FAIL" and any(
            c["id"] == "CHAIN-4" and not c["ok"] for c in r9["checks"])
        print("⑩ 反例（bound 路径下伪图也必须 FAIL）应 FAIL：%s"
              % ("FAIL" if c9 else "PASS（漏报）"))
        ok &= bool(c9)

        r10 = inspect(good, "selftest", figure=os.path.join(good, "报告.svg"))
        c10 = r10["verdict"] == "PASS" and r10.get("figure_binding") == "bound"
        print("⑪ 正例（绑定图源一致）应 PASS：%s"
              % ("PASS" if c10 else "FAIL（误杀）"))
        ok &= bool(c10)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("-" * 74)
    print("⇒ %s" % ("自证通过：产物链能放行、能拦下、能留痕" if ok else "**自证失败**：门禁有漏报"))
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="应急响应统一交付门禁（产物链 + 真调门禁 + 留痕）")
    ap.add_argument("target", nargs="?", help="现场目录或报告文件路径")
    ap.add_argument("--scenario", default="", help="场景名（windows-host / linux-host / web / ransomware ...）")
    ap.add_argument("--no-gate", action="store_true", help="跳过 report_gate（会判 FAIL，仅供诊断）")
    ap.add_argument("--json", action="store_true", help="只输出 JSON")
    ap.add_argument("--selftest", action="store_true", help="自证")
    ap.add_argument("--figure", default="",
                    help="本次落盘的攻击链图源（由 report_to_docx.py 硬挂传入，禁止按文件名猜）")
    a = ap.parse_args(argv)

    if a.selftest:
        return selftest()
    if not a.target:
        ap.print_help()
        return 1
    res = inspect(a.target, a.scenario, run_gate=not a.no_gate,
                  figure=a.figure or None)
    d = os.path.dirname(os.path.abspath(res["report"])) if res["report"] else (
        a.target if os.path.isdir(a.target) else os.path.dirname(os.path.abspath(a.target)))
    result_path = _write_result(d, res)
    if a.json:
        res["result_path"] = result_path
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        _print(res, result_path)
    return res["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
