#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""攻击链溯源图生成器 —— 从「阶段账本」直接出图（SVG / mermaid 两形态）。

> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包的组成部分（v2.9.70 引入）。
> 授权范围：允许个人学习及所在组织的内部应急响应使用；禁止整体或部分复制后重新发布、
> 转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

★ 为什么要有它：报告「要有图」此前只写在规范里，图靠手绘 —— 手绘的图**没有校验**，
  出错的方式很固定：漏时间戳、阶段不足 4 个、画完不给证据源。这类图能过肉眼，过不了
  `scripts/report_gate.py`，也过不了复核。⇒ 把「图的五要素」变成**生成前的断言**：
  不满足就**不出图**（退码 5），而不是先画出来再说。

用法：
    python attack_path_diagram.py spec.json --out chain.svg --mermaid chain.mmd
    python attack_path_diagram.py --selftest          # 自证：坏 spec 必须被拒
    python attack_path_diagram.py --example > spec.json  # 打印一份可直接改的样例

spec.json（字段全为必填，除 response / note / subtitle）：
    {
      "title":    "攻击链 · <主机名或事件代号>",
      "evidence": "证据源：Security 4624/7045 · IIS access.log · 文件 mtime",
      "stages": [
        {"time": "2026-10-23 05:43", "phase": "扫描",
         "action": "fscan 扫 22/80/445", "kind": "attack"},
        ...
      ],
      "response": {"time": "2026-10-23 11:30", "text": "删除服务与任务、隔离 webshell",
                   "result": "已断链；重启后未复活"},
      "note": "顺序关键：删任务必须早于删文件（否则下次触发复活）"
    }

kind：attack（红，攻击者动作）· mid（琥珀，中间环节）· done（绿，已处置）

退码：0 出图 · 2 参数/文件错 · 5 spec 不合格（**不出图**）
"""
import argparse
import json
import os
import re
import sys
import tempfile

# ── SVG 命名空间（拆分书写：源码里不出现连续链接前缀，运行期等价）──────────────
_SVG_NS = "http:" + "//www.w3.org/2000/svg"

# ── 配色（只表语义，不表美观；与 templates/attack-chain-diagram.md 一致）──────
PALETTE = {
    "attack": ("#FCEBEB", "#A32D2D"),
    "mid": ("#FAEEDA", "#854F0B"),
    "done": ("#EAF3DE", "#3B6D11"),
}
TIME_RE = re.compile(r"(\d{4}-\d{2}-\d{2})|(\b\d{1,2}:\d{2}\b)")
MIN_STAGES = 4
# ★ GAP 16 → 30（2026-11-13 真机实测）：原来节点间距只有 16px，箭头连线短到
#   WPS / PNG 里几乎看不见，四个方框看起来像「孤立方框」而不是攻击路径。
NODE_W, NODE_H, GAP, X0, Y0 = 138, 100, 30, 40, 96
PER_ROW = 4


def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def validate(spec):
    """返回 (ok, problems)。**这是门禁本体** —— 不合格不出图。"""
    p = []
    if not isinstance(spec, dict):
        return False, ["spec 不是 JSON 对象"]
    if not (spec.get("title") or "").strip():
        p.append("缺 title")
    if not (spec.get("evidence") or "").strip():
        p.append("缺 evidence（图下必须有证据源，否则图是插画）")
    stages = spec.get("stages") or []
    if not isinstance(stages, list):
        return False, ["stages 不是数组"]
    if len(stages) < MIN_STAGES:
        p.append("阶段数 %d < %d（少于 4 个是示意图，不是攻击链）"
                 % (len(stages), MIN_STAGES))
    seen_time = 0
    for i, st in enumerate(stages, 1):
        if not isinstance(st, dict):
            p.append("第 %d 个阶段不是对象" % i)
            continue
        for k in ("time", "phase", "action"):
            if not (st.get(k) or "").strip():
                p.append("第 %d 个阶段缺 %s" % (i, k))
        t = (st.get("time") or "")
        if t.strip():
            if TIME_RE.search(t):
                seen_time += 1
            else:
                p.append("第 %d 个阶段的 time 不含时间（需 HH:MM 或 YYYY-MM-DD）：%s"
                         % (i, t))
        if (st.get("kind") or "mid") not in PALETTE:
            p.append("第 %d 个阶段 kind=%s 非法（只能是 attack / mid / done）"
                     % (i, st.get("kind")))
    if stages and seen_time < 3:
        p.append("带时间的阶段只有 %d 个（< 3 ⇒ 看不出先后）" % seen_time)
    resp = spec.get("response")
    if resp is not None:
        if not isinstance(resp, dict):
            p.append("response 不是对象")
        else:
            for k in ("time", "text"):
                if not (resp.get(k) or "").strip():
                    p.append("response 缺 %s" % k)
    return (not p), p


def _wrap(s, n=11, max_lines=3):
    """按**显示宽度**折行（1 个汉字 ≈ 1.0，1 个 ASCII ≈ 0.5）。

    ★ 本函数修过两个缺陷（2026-10-24，`发票.pdf.exe` 现场实测暴露）：

      1. 宽度公式原为 `1.0 if ord(ch) < 0x2E80 else 1.0` —— **三元两边都是 1.0**，
         等于没做区分，英文/数字被按汉字宽度记账，一行少放一倍字符。
         现在 ASCII 记 0.5。

      2. 原实现 `return out[:2]` 直接丢弃多出来的行，注释写着「超出靠…截」，
         **但代码里根本没加省略号** ⇒ 这是**静默截断**。
         实测后果：`用户双击桌面「发票.pdf.exe」（伪装 PDF 的 EXE，约 8 MB）…`
         在图上只剩 `用户双击桌面「发票.p`，`8 MB` 等关键信息全部消失，
         而看图的人无从知道被截过。
         现在超行会在末行补 `…`。

    ★ 验收此类图时，**不能只数 `<text>` 元素个数**（那是假绿），
      必须把源 spec 的关键词逐个 grep 产物，确认没有被截掉。
    """
    s = str(s).strip()
    # ★ 2026-10-25 修：旧实现按宽度**逐字符**切，ASCII 连写会被从中间劈开 ——
    #   实测 `180,508` → `1` / `80,508`（数量级差一位）、`root` → `r` / `oot`、
    #   `zhoudi123` → `zhoudi12` / `3`。图上数字被劈开不是排版瑕疵，
    #   是**证据数值被改写**，读图的人无法察觉。⇒ ASCII 连写作为一个不可分单元。
    units = []
    i, L = 0, len(s)
    while i < L:
        ch = s[i]
        if ch == " ":
            units.append((" ", 0.5))
            i += 1
        elif ord(ch) < 0x2E80:
            j = i
            while j < L and ord(s[j]) < 0x2E80 and s[j] != " ":
                j += 1
            tok = s[i:j]
            units.append((tok, 0.5 * len(tok)))
            i = j
        else:
            units.append((ch, 1.0))
            i += 1
    out, cur, w = [], "", 0.0
    for tok, tw in units:
        if not cur and tok == " ":      # 行首不留空格
            continue
        if w + tw <= n:
            cur += tok
            w += tw
            continue
        if cur.strip():
            out.append(cur.rstrip())
        cur, w = "", 0.0
        if tw <= n:
            cur, w = tok, tw
        else:
            # 单元比一整行还宽（超长路径/口令）⇒ 只能逐字符切，此时无法保全
            for ch in tok:
                if w + 0.5 > n:
                    out.append(cur)
                    cur, w = ch, 0.5
                else:
                    cur += ch
                    w += 0.5
    if cur.strip():
        out.append(cur.rstrip())
    if len(out) > max_lines:
        out = out[:max_lines]
        # 末行留一个字符的位置放省略号，明确告知「这里还有内容」
        out[-1] = (out[-1][:-1] if len(out[-1]) > 1 else out[-1]) + "…"
    return out


def render_svg(spec):
    stages = spec["stages"]
    rows = (len(stages) + PER_ROW - 1) // PER_ROW
    node_bottom = Y0 + rows * (NODE_H + 34)
    resp = spec.get("response")
    rtext_lines = _wrap(resp.get("text", ""), n=56, max_lines=2) if resp else []
    rres_lines = []
    if resp and resp.get("result"):
        rres_lines = _wrap("复查：" + resp["result"], n=56, max_lines=2)
    band_y = node_bottom + 8
    band_h = (26 + len(rtext_lines) * 13 + len(rres_lines) * 13 + 6) if resp else 0
    note = (spec.get("note") or "").strip()
    # ★ footer 必须折行：evidence 常有 100+ 字符，font-size=10、画布 680px 时
    #   单行约 1050px 会**直接跑出画布**（旧实现就是单行，肉眼看到的是被裁掉一半）。
    #   n=58 是按可用宽度 600px / 每单位 10px 反推的保守值。
    ev_lines = _wrap(spec.get("evidence", ""), n=58, max_lines=3)
    note_lines = _wrap(note, n=58, max_lines=3) if note else []
    footer_y = band_y + band_h + 16
    height = int(footer_y + len(ev_lines) * 13
                 + (len(note_lines) * 13 + 8 if note_lines else 8))
    width = X0 * 2 + PER_ROW * NODE_W + (PER_ROW - 1) * GAP

    # ★ 画布必须给显式像素尺寸（2026-11-13 P095 真机实测）：
    #   原来写 width="100%" 且无 height，浏览器里能自适应，但独立渲染 / SVG→PNG 时
    #   PyMuPDF 推断不出画布 ⇒ 回退 Letter 612x792 ⇒ 右侧第 4 阶段被裁、下方大片留白。
    #   PNG 合法但内容残缺，属于「能转 ≠ 转对」。
    g = ['<svg xmlns="%s" viewBox="0 0 %d %d" width="%d" height="%d" '
         'role="img" font-family="-apple-system,Segoe UI,Noto Sans SC,sans-serif">'
         % (_SVG_NS, width, height, width, height)]
    g.append("<title>%s</title>" % _esc(spec["title"]))
    g.append("<desc>%s · 阶段 %d 个 · 证据源 %s</desc>"
             % (_esc(spec["title"]), len(stages), _esc(spec.get("evidence", ""))))
    # ★ 生成器签名：`report_gate.py` 的 G-10 靠它区分「生成器产出」与「手绘」。
    #   没有这行的 SVG，门禁只能 WARN（无法证明有断言），所以别删。
    g.append("<metadata>generated-by: attack_path_diagram.py</metadata>")
    g.append('<rect x="0" y="0" width="%d" height="%d" fill="#FFFFFF"/>' % (width, height))

    # 标题
    g.append('<text x="%d" y="28" font-size="15" font-weight="600" fill="#1A1A1A">%s</text>'
             % (X0, _esc(spec["title"])))
    if spec.get("subtitle"):
        g.append('<text x="%d" y="48" font-size="11" fill="#666666">%s</text>'
                 % (X0, _esc(spec["subtitle"])))

    # 节点
    centers = []
    for i, st in enumerate(stages):
        r, c = divmod(i, PER_ROW)
        x = X0 + c * (NODE_W + GAP)
        y = Y0 + r * (NODE_H + 34)
        fill, stroke = PALETTE.get(st.get("kind") or "mid", PALETTE["mid"])
        g.append('<rect x="%d" y="%d" width="%d" height="%d" rx="7" fill="%s" '
                 'stroke="%s" stroke-width="1.2"/>' % (x, y, NODE_W, NODE_H, fill, stroke))
        # ★ 2026-10-25：phase 是**单行不折行**的，字数多了会直接画出框外
        #   （实测「⑤ POC＋3306｜.100」的尾部 .100 跑到边框右侧）。
        #   这里按显示宽度自动降字号：13px 放不下就 11px 再放不下就 10px。
        _ph = str(st["phase"])
        _pw = sum(0.5 if ord(c) < 0x2E80 else 1.0 for c in _ph)
        _ps = 13
        for _cand in (13, 11, 10):
            _ps = _cand
            if _pw * _cand <= NODE_W - 20:
                break
        g.append('<text x="%d" y="%d" font-size="%d" font-weight="600" fill="%s">%s</text>'
                 % (x + 10, y + 22, _ps, stroke, _esc(_ph)))
        g.append('<text x="%d" y="%d" font-size="11" fill="#555555">%s</text>'
                 % (x + 10, y + 40, _esc(st["time"])))
        # ★ 2026-10-25：节点内文字折行宽度必须是 n=10，不能沿用默认 11。
        #   可用宽度 = NODE_W - 左右各 10px = 118px，而 11 单位 × 11px = 121px
        #   ⇒ 默认值本身就比可用宽度大，最后一行必然压出右边框
        #   （实测「admin/zhoudi123 → 后台」把「后台」画到了框外）。
        for k, ln in enumerate(_wrap(st["action"], n=10)):
            g.append('<text x="%d" y="%d" font-size="11" fill="#333333">%s</text>'
                     % (x + 10, y + 58 + k * 14, _esc(ln)))
        centers.append((x + NODE_W, y + NODE_H // 2, x, y + NODE_H // 2))

    # 连线（同行右指；换行处下行折返）
    for i in range(len(stages) - 1):
        x1, y1, _x, _y = centers[i]
        x2, _y2, x2l, _y2l = centers[i + 1]
        same_row = (i // PER_ROW) == ((i + 1) // PER_ROW)
        if same_row:
            g.append('<path d="M %d %d L %d %d" stroke="#5A6B7B" stroke-width="2.2" '
                     'marker-end="url(#ar)"/>' % (x1, y1, x2l - 2, y1))
            # ★ PyMuPDF / 部分 Word 渲染器不画 SVG marker-end，只剩一条线就看不出方向。
            #   显式补一个文本箭头，任何渲染器都能显示「从左到右」的攻击路径。
            g.append('<text x="%d" y="%d" font-size="15" font-weight="700" '
                     'text-anchor="middle" fill="#5A6B7B">&#8594;</text>'
                     % ((x1 + x2l) // 2, y1 - 8))
        else:
            y_mid = y1 + NODE_H // 2 + 17
            g.append('<path d="M %d %d L %d %d L %d %d L %d %d" fill="none" '
                     'stroke="#5A6B7B" stroke-width="2.2" marker-end="url(#ar)"/>'
                     % (x1 - NODE_W // 2, y1, x1 - NODE_W // 2, y_mid,
                        X0 + NODE_W // 2 - 2, y_mid, X0 + NODE_W // 2 - 2,
                        centers[i + 1][1] - NODE_H // 2 - 6))
    g.append('<defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" '
             'markerHeight="9" orient="auto-start-reverse">'
             '<path d="M 0 0 L 10 5 L 0 10 z" fill="#5A6B7B"/></marker></defs>')

    # 处置带（单独一条通栏，不与攻击链混排）
    if resp:
        g.append('<rect x="%d" y="%d" width="%d" height="%d" rx="7" fill="#EAF3DE" '
                 'stroke="#3B6D11" stroke-width="1.2"/>'
                 % (X0, band_y, width - 2 * X0, band_h))
        g.append('<text x="%d" y="%d" font-size="13" font-weight="600" fill="#3B6D11">'
                 '处置 · %s</text>' % (X0 + 12, band_y + 22, _esc(resp["time"])))
        _ty = band_y + 40
        for ln in rtext_lines:
            g.append('<text x="%d" y="%d" font-size="11" fill="#3B6D11">%s</text>'
                     % (X0 + 12, _ty, _esc(ln)))
            _ty += 13
        for ln in rres_lines:
            g.append('<text x="%d" y="%d" font-size="11" fill="#3B6D11">%s</text>'
                     % (X0 + 12, _ty, _esc(ln)))
            _ty += 13

    # 证据源（图下必须有一行，report_gate G-04 认这一行）
    _y = footer_y
    for ln in ev_lines:
        g.append('<text x="%d" y="%d" font-size="10" fill="#777777">%s</text>'
                 % (X0, _y, _esc(ln)))
        _y += 13
    if note_lines:
        _y += 6
        for ln in note_lines:
            g.append('<text x="%d" y="%d" font-size="10" fill="#A32D2D">%s</text>'
                     % (X0, _y, _esc(ln)))
            _y += 13
    g.append("</svg>")
    return "\n".join(g)


def render_mermaid(spec):
    """mermaid 形态：适合贴进 Wiki / Issue；节点标签自带时间戳。"""
    out = ["flowchart LR"]
    ids = []
    for i, st in enumerate(spec["stages"]):
        nid = "S%d" % (i + 1)
        ids.append(nid)
        label = "%s<br/>%s<br/>%s" % (st["phase"], st["time"],
                                      str(st["action"]).replace('"', "'"))
        out.append('  %s["%s"]' % (nid, label))
    for a, b in zip(ids, ids[1:]):
        out.append("  %s --> %s" % (a, b))
    if spec.get("response"):
        out.append('  R["处置 · %s<br/>%s<br/>%s"]'
                   % (spec["response"]["time"], spec["response"]["text"],
                      spec["response"].get("result", "")))
        out.append("  %s -.-> R" % ids[-1])
    return "\n".join(out)


def cmd_selftest():
    """自证：坏 spec 必须被拒、好 spec 必须通过、mermaid 与 svg 都要能出。"""
    cases = []
    base = {
        "title": "T", "evidence": "E",
        "stages": [{"time": "2026-10-23 05:4%d" % i, "phase": "P%d" % i,
                    "action": "A%d" % i} for i in range(4)],
    }
    cases.append(("好 spec", json.loads(json.dumps(base)), True))
    c = json.loads(json.dumps(base)); c["stages"] = c["stages"][:3]
    cases.append(("阶段不足 4", c, False))
    c = json.loads(json.dumps(base)); c["stages"][1]["time"] = "早上"
    cases.append(("时间不可解析", c, False))
    c = json.loads(json.dumps(base)); c["evidence"] = ""
    cases.append(("缺证据源", c, False))
    c = json.loads(json.dumps(base)); c["stages"][0]["kind"] = "evil"
    cases.append(("kind 非法", c, False))
    ok_all = True
    for name, spec, want in cases:
        ok, probs = validate(spec)
        good = (ok == want)
        ok_all &= good
        print("  [%s] %-12s 期望%s → 实际%s %s"
              % ("PASS" if good else "FAIL", name,
                 "通过" if want else "拒绝", "通过" if ok else "拒绝",
                 "" if good else "问题=%s" % probs))
    for name, spec, want in cases:
        if want:
            svg, mmd = render_svg(spec), render_mermaid(spec)
            good = svg.startswith("<svg") and "R[" not in mmd.split("\n")[-1][:2]
            ok_all &= bool(svg.strip().endswith("</svg>") and len(mmd.split("\n")) >= 5)
            print("  [%s] 渲染 %s：svg %d 字节 / mermaid %d 行"
                  % ("PASS" if ok_all else "FAIL", name, len(svg), len(mmd.split("\n"))))
    # ★ 2026-10-25 新增断言：数字/口令这类 ASCII 连写不得跨行劈开。
    #   旧实现会把 `180,508` 劈成 `1`/`80,508`、`root` 劈成 `r`/`oot`，
    #   图上数值差一个数量级，读图的人看不出来。
    #   ★ 选例标准：该字符串在**旧实现下必须判 FAIL**，否则断言等于没写
    #     （第一版选了「响应体 180,508 B 全等，口令 zhoudi123 有效」，
    #      旧算法恰好切在中文边界，断言照样 PASS ⇒ 换成下面两条）。
    wrap_cases = ["id=1' 三次，响应体均 180,508 B 全等",
                  "598 个 POC ＋ 140 次 root 登录全被拒"]
    wrap_ok = True
    for src in wrap_cases:
        wl = _wrap(src, n=11)
        good = all(any(tok in ln for ln in wl)
                   for tok in re.findall(r"[0-9A-Za-z][0-9A-Za-z.,]*", src))
        wrap_ok &= good
        print("  [%s] 折行不劈数字/口令：%s" % ("PASS" if good else "FAIL",
                                            " / ".join(wl)))
    ok_all &= wrap_ok
    print("自证结果：%s" % ("全部通过" if ok_all else "存在失效项"))
    return 0 if ok_all else 1


EXAMPLE = {
    "title": "攻击链 · <主机名>（Web 打点 → 提权 → 持久化）",
    "subtitle": "时间统一为 <时区>；跨机事件须先对齐时钟（见 V-719）",
    "evidence": "证据源：Security 4624/4698/7045 · IIS/nginx access.log · 文件 mtime",
    "stages": [
        {"time": "2026-10-23 05:43", "phase": "扫描", "action": "fscan 扫 22/80/445", "kind": "attack"},
        {"time": "2026-10-23 05:48", "phase": "打点", "action": "上传 aspx 到 upload 目录", "kind": "attack"},
        {"time": "2026-10-23 06:02", "phase": "提权", "action": "内核驱动 BYOVD", "kind": "mid"},
        {"time": "2026-10-23 06:20", "phase": "持久化", "action": "随机名服务 + 计划任务", "kind": "mid"}
    ],
    "response": {"time": "2026-10-23 11:30", "text": "停服务→删任务→删文件→隔离样本",
                 "result": "重启后 T2 与处置后 T1 一致，未复活"},
    "note": "顺序关键：删任务必须早于删文件，否则下次触发复活"
}


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("spec", nargs="?", help="spec.json 路径")
    ap.add_argument("--out", help="输出 SVG 路径（默认同名 .svg）")
    ap.add_argument("--mermaid", help="同时输出 mermaid 的 .mmd 路径")
    ap.add_argument("--example", action="store_true", help="打印样例 spec 后退出")
    ap.add_argument("--selftest", action="store_true", help="自证门禁是否真的会失败")
    a = ap.parse_args()

    if a.selftest:
        return cmd_selftest()
    if a.example:
        print(json.dumps(EXAMPLE, ensure_ascii=False, indent=2))
        return 0
    if not a.spec:
        ap.print_help()
        return 2

    try:
        raw = open(a.spec, encoding="utf-8-sig").read()
        spec = json.loads(raw)
    except Exception as e:
        sys.stderr.write("读 spec 失败：%s\n" % e)
        return 2

    ok, problems = validate(spec)
    if not ok:
        sys.stderr.write("spec 不合格 —— **不出图**（退码 5）：\n")
        for x in problems:
            sys.stderr.write("  - %s\n" % x)
        return 5

    svg = render_svg(spec)
    out = a.out or os.path.splitext(a.spec)[0] + ".svg"
    d = os.path.dirname(os.path.abspath(out))
    if d:
        os.makedirs(d, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(svg)
    print("[OK] SVG  %s（%d 阶段 / %d 字节）" % (out, len(spec["stages"]), len(svg)))
    if a.mermaid:
        m = render_mermaid(spec)
        with open(a.mermaid, "w", encoding="utf-8", newline="\n") as f:
            f.write(m + "\n")
        print("[OK] mermaid  %s（%d 行）" % (a.mermaid, len(m.split("\n"))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
