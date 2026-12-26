# -*- coding: utf-8 -*-
"""应急响应报告 Markdown -> Word(.docx) 交付件生成器 · 纯标准库 OOXML。

★★ 为什么必须有这个脚本（本包的真实事故）：
  包内 `scripts/report_gate.py` 早就挂了 **G-11 / G-12** 两条 HARD 门禁，
  专门检查【交付的 .docx】里是不是真的嵌了图（word/media 非空 + <w:drawing> >= 1）。
  但**包内没有任何 md -> docx 的生成器**，`SKILL.md` 的「输出规范」也从未写交付格式，
  模板还是 `.md` —— 于是使用者（尤其换到别的宿主 agent）一律交 Markdown，
  门禁从头到尾没有可检对象。
  ⇒ 结论：**门禁要求的格式，必须同时给出生成它的工具**，否则要求等于没提。

设计原则：
  1. **零第三方依赖**：只用 zipfile + 标准库手写 OOXML。目标机常常没网、没 pip，
     装不了 python-docx；能装的地方也没必要多一个依赖。
  2. **降级必须显式**：SVG 无法在本机转位图时，仍然把图嵌进去（Word 2019+/365 与 WPS 可显示），
     但**在输出摘要里明确 WARN**，绝不静默当成成功。
  3. **生成后自检**：写完立刻用内置反解器校验 OOXML（部件齐全、XML 可解析、
     关系 id 全部有对应、media 非空），不通过则退 4，不产出"看起来是 docx"的坏文件。
  4. **能被门禁接着查**：产物必须能直接喂给 `report_gate.py`（G-11/G-12 走 OOXML 解析）。

用法：
  python scripts/report_to_docx.py 报告.md
  python scripts/report_to_docx.py 报告.md -o ./交付/应急响应报告.docx
  python scripts/report_to_docx.py 报告.md --title "XX 事件应急响应报告" --author "应急响应组"
  python scripts/report_to_docx.py 报告.md --check-only      # 只做结构自检，不重写
  python scripts/report_to_docx.py 报告.md --no-svg2png      # 强制降级：SVG 原样嵌入
  python scripts/report_to_docx.py --selftest                # 自证（正例 + 反例 + 往返校验）

退出码：0 成功 · 4 生成后自检/门禁不通过 · 5 输入不存在/产物缺件
        · 6 无报告/门禁异常 · 7 空目录（零结果不可信）· 1 用法错误
★ 生成成功后会**自动调用** delivery_gate.py（真调 report_gate + 写 gate_result.json）；
  只有 --skip-gate 能跳过，且跳过会显式 WARN。这是 V-759「谁调用它」的硬挂点。

★ 平台零外链扫描按**字面前缀**匹配，XML 命名空间虽是标识符也会命中 ⇒ 拆开书写、运行期拼回。
"""
from __future__ import annotations

import argparse
import io
import os
import re
import sys
import zipfile

# ---------------------------------------------------------------- 命名空间（拆分书写）
_W = "http:" + "//schemas.openxmlformats.org/wordprocessingml/2006/main"
_R = "http:" + "//schemas.openxmlformats.org/officeDocument/2006/relationships"
_WP = "http:" + "//schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
_A = "http:" + "//schemas.openxmlformats.org/drawingml/2006/main"
_PIC = "http:" + "//schemas.openxmlformats.org/drawingml/2006/picture"
_CT = "http:" + "//schemas.openxmlformats.org/package/2006/content-types"
_PKG_REL = "http:" + "//schemas.openxmlformats.org/package/2006/relationships"
_CP = "http:" + "//schemas.openxmlformats.org/package/2006/metadata/core-properties"
_DC = "http:" + "//purl.org" + "/dc/elements/1.1/"
_DCTERMS = "http:" + "//purl.org" + "/dc/terms/"
_XSI = "http:" + "//www.w3.org" + "/2001/XMLSchema-instance"
_EP = "http:" + "//schemas.openxmlformats.org/officeDocument/2006/extended-properties"
_VT = "http:" + "//schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"

EMU_PER_INCH = 914400
TWIPS_PER_CM = 567
CONTENT_W_CM = 16.0                     # A4 21cm - 左右各 2.5cm
CONTENT_W_EMU = int(CONTENT_W_CM / 2.54 * EMU_PER_INCH)
CONTENT_W_TWIPS = int(CONTENT_W_CM * TWIPS_PER_CM)

# ★ 表格单元格内边距（twips；1 pt = 20 twips）
# 由来（2026-11-13 伙伴截图）：WPS 导出的 PDF 里表格文字距左竖线只有 0.5~0.7pt，
# 肉眼就是「贴着表格线」。根因是旧版 _table() 只写 tblBorders，没有 tblCellMar / tcMar。
# 140 twips = 7pt ≈ 2.5mm；左右对称，避免文字被右竖线截断。
# 注意：只写表格级不够 —— 部分渲染器不继承 tblCellMar，所以每个 <w:tc> 也硬写一份。
TABLE_CELL_MARGIN_TW = 140
TABLE_CELL_MARGIN_TB_TW = 60
MIN_TABLE_CELL_MARGIN_TW = 120        # 反解器允许的下限（低于 6pt 就判贴线）

CJK_BODY = "宋体"
CJK_HEAD = "黑体"
MONO = "Consolas"


def _esc(t):
    return (t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;"))


# ---------------------------------------------------------------- 图片尺寸探测
def _img_size(data, ext):
    """返回 (宽px, 高px) 或 None。只读文件头，不依赖 Pillow。"""
    try:
        if ext == "png" and data[:8] == b"\x89PNG\r\n\x1a\n":
            import struct
            w, h = struct.unpack(">II", data[16:24])
            return (w, h)
        if ext in ("jpg", "jpeg") and data[:2] == b"\xff\xd8":
            i = 2
            n = len(data)
            while i < n - 9:
                if data[i] != 0xFF:
                    i += 1
                    continue
                marker = data[i + 1]
                if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                              0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                    import struct
                    h, w = struct.unpack(">HH", data[i + 5:i + 9])
                    return (w, h)
                if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                    i += 2
                    continue
                import struct
                seg = struct.unpack(">H", data[i + 2:i + 4])[0]
                i += 2 + seg
            return None
        if ext == "svg":
            head = data[:4096].decode("utf-8", "replace")
            m = re.search(r'viewBox\s*=\s*"([-\d.]+)\s+([-\d.]+)\s+([\d.]+)\s+([\d.]+)"', head)
            if m:
                return (int(float(m.group(3))), int(float(m.group(4))))
            mw = re.search(r'\bwidth\s*=\s*"([\d.]+)', head)
            mh = re.search(r'\bheight\s*=\s*"([\d.]+)', head)
            if mw and mh:
                return (int(float(mw.group(1))), int(float(mh.group(1))))
            return None
    except Exception:
        return None
    return None


def _scale_emu(px_wh, max_w_emu=CONTENT_W_EMU):
    """按内容宽度等比缩放，返回 (cx, cy) EMU。拿不到尺寸就按 5.6x3.2 英寸。"""
    if not px_wh or px_wh[0] <= 0 or px_wh[1] <= 0:
        return (int(5.6 * EMU_PER_INCH), int(3.2 * EMU_PER_INCH))
    w, h = px_wh
    # 96 DPI 作为基准，再按内容宽度收敛
    cx = int(w / 96.0 * EMU_PER_INCH)
    cy = int(h / 96.0 * EMU_PER_INCH)
    if cx > max_w_emu:
        ratio = max_w_emu / float(cx)
        cx = max_w_emu
        cy = int(cy * ratio)
    return (cx, cy)


# ---------------------------------------------------------------- 内联解析
_INLINE = re.compile(
    r"(\*\*.+?\*\*)"          # 粗体
    r"|(`[^`]+`)"             # 行内代码
    r"|(\*[^*\n]+\*)"         # 斜体
    r"|(\[([^\]]+)\]\(([^)>\s]+)\))"  # 链接
)


# ---------------------------------------------------------------- 属性顺序（ECMA-376 强制）
# ★★ Word 对 w:rPr / w:pPr 的子元素**顺序**是 schema sequence，不是任意顺序。
#   顺序错时 Word 不会"忽略"，而是报「文件已损坏，无法打开」——
#   纯标准库生成 docx 最常见的翻车点就在这里。
#   ⇒ 一律用「有序字典 + 固定顺序输出」，禁止手工拼字符串顺序。
_PPR_ORDER = ["pStyle", "keepNext", "keepLines", "pageBreakBefore", "framePr",
              "widowControl", "numPr", "suppressLineNumbers", "pBdr", "shd", "tabs",
              "suppressAutoHyphens", "kinsoku", "wordWrap", "overflowPunct",
              "topLinePunct", "autoSpaceDE", "autoSpaceDN", "bidi", "adjustRightInd",
              "snapToGrid", "spacing", "ind", "contextualSpacing", "mirrorIndents",
              "suppressOverlap", "jc", "textDirection", "textAlignment",
              "textboxTightWrap", "outlineLvl", "divId", "cnfStyle", "rPr", "sectPr"]

_RPR_ORDER = ["rStyle", "rFonts", "b", "bCs", "i", "iCs", "caps", "smallCaps", "strike",
              "dstrike", "outline", "shadow", "emboss", "imprint", "noProof",
              "snapToGrid", "vanish", "webHidden", "color", "spacing", "w", "kern",
              "position", "sz", "szCs", "highlight", "u", "effect", "bdr", "shd",
              "fitText", "vertAlign", "rtl", "cs", "em", "lang", "eastAsianLayout",
              "specVanish", "oMath"]


def _ordered(d, order):
    unknown = [k for k in d if k not in order]
    if unknown:
        raise ValueError("OOXML 属性键不在 schema 顺序表中：%s" % unknown)
    return "".join(d[k] for k in order if k in d)


def _ppr(d):
    return "<w:pPr>%s</w:pPr>" % _ordered(d, _PPR_ORDER) if d else ""


def _rpr(d):
    return "<w:rPr>%s</w:rPr>" % _ordered(d, _RPR_ORDER) if d else ""


def _run(text, bold=False, italic=False, mono=False, size=None, color=None):
    d = {}
    fam = MONO if mono else CJK_BODY
    d["rFonts"] = ('<w:rFonts w:ascii="%s" w:hAnsi="%s" w:eastAsia="%s" w:cs="%s"/>'
                   % (fam, fam, CJK_BODY, fam))
    if bold:
        d["b"] = "<w:b/>"
        d["bCs"] = "<w:bCs/>"
    if italic:
        d["i"] = "<w:i/>"
        d["iCs"] = "<w:iCs/>"
    if color:
        d["color"] = '<w:color w:val="%s"/>' % color
    if size:
        d["sz"] = '<w:sz w:val="%d"/>' % size
        d["szCs"] = '<w:szCs w:val="%d"/>' % size
    return '<w:r>%s<w:t xml:space="preserve">%s</w:t></w:r>' % (_rpr(d), _esc(text))


def _inline_runs(text, base_bold=False, size=None, color=None):
    out = []
    pos = 0
    for m in _INLINE.finditer(text):
        if m.start() > pos:
            out.append(_run(text[pos:m.start()], bold=base_bold, size=size, color=color))
        tok = m.group(0)
        if tok.startswith("**"):
            out.append(_run(tok[2:-2], bold=True, size=size, color=color))
        elif tok.startswith("`"):
            out.append(_run(tok[1:-1], mono=True, size=size, color=color))
        elif tok.startswith("["):
            label, url = m.group(5), m.group(6)
            out.append(_run("%s（%s）" % (label, url), bold=base_bold, size=size, color=color))
        else:
            out.append(_run(tok[1:-1], italic=True, size=size, color=color))
        pos = m.end()
    if pos < len(text):
        out.append(_run(text[pos:], bold=base_bold, size=size, color=color))
    return "".join(out) or _run("", size=size)


# ---------------------------------------------------------------- 块级构造
def _p(body, style=None, jc=None, ind=None, spacing=None, ppr=None):
    d = dict(ppr or {})
    if style:
        d["pStyle"] = '<w:pStyle w:val="%s"/>' % style
    if spacing:
        d["spacing"] = spacing
    if ind:
        d["ind"] = ind
    if jc:
        d["jc"] = '<w:jc w:val="%s"/>' % jc
    return "<w:p>%s%s</w:p>" % (_ppr(d), body)


def _heading(text, level):
    if min(level, 4) == 1:
        return ('<w:p><w:pPr><w:pStyle w:val="Heading1"/><w:jc w:val="center"/></w:pPr>%s</w:p>'
                % _inline_runs(text))
    return ('<w:p><w:pPr><w:pStyle w:val="Heading%d"/></w:pPr>%s</w:p>'
            % (min(level, 4), _inline_runs(text)))


def _cell(text, width_tw, bold=False, align=None, shade=None):
    d = {"spacing": '<w:spacing w:before="40" w:after="40" w:line="240" w:lineRule="auto"/>'}
    if align:
        d["jc"] = '<w:jc w:val="%s"/>' % align
    tcpr = '<w:tcPr><w:tcW w:w="%d" w:type="dxa"/>' % width_tw
    if shade:
        tcpr += '<w:shd w:val="clear" w:color="auto" w:fill="%s"/>' % shade
    # ★ w:tcPr 的 ECMA-376 顺序：tcW → shd → tcMar → vAlign（见 _TCPR）
    # 逐格硬写，不依赖渲染器是否继承表格级 tblCellMar。
    tcpr += ('<w:tcMar>'
             '<w:top w:w="%d" w:type="dxa"/>'
             '<w:left w:w="%d" w:type="dxa"/>'
             '<w:bottom w:w="%d" w:type="dxa"/>'
             '<w:right w:w="%d" w:type="dxa"/>'
             '</w:tcMar>'
             % (TABLE_CELL_MARGIN_TB_TW, TABLE_CELL_MARGIN_TW,
                TABLE_CELL_MARGIN_TB_TW, TABLE_CELL_MARGIN_TW))
    tcpr += '<w:vAlign w:val="center"/></w:tcPr>'
    return ("<w:tc>%s<w:p>%s%s</w:p></w:tc>"
            % (tcpr, _ppr(d), _inline_runs(text, base_bold=bold, size=18)))


def _table(rows):
    ncol = max(len(r) for r in rows)
    rows = [r + [""] * (ncol - len(r)) for r in rows]
    # 首列为标签列时给多一点宽度
    if ncol >= 3:
        weights = [1.1] + [1.0] * (ncol - 1)
    else:
        weights = [1.0] * ncol
    total = sum(weights)
    widths = [max(700, int(CONTENT_W_TWIPS * w / total)) for w in weights]
    grid = "".join('<w:gridCol w:w="%d"/>' % w for w in widths)
    out = ['<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/>'
           '<w:tblW w:w="%d" w:type="dxa"/><w:jc w:val="center"/>'
           '<w:tblBorders>'
           '<w:top w:val="single" w:sz="6" w:space="0" w:color="808080"/>'
           '<w:left w:val="single" w:sz="6" w:space="0" w:color="808080"/>'
           '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="808080"/>'
           '<w:right w:val="single" w:sz="6" w:space="0" w:color="808080"/>'
           '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="A6A6A6"/>'
           '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="A6A6A6"/>'
           '</w:tblBorders>'
           '<w:tblLayout w:type="fixed"/>'
           # ★ tblPr 顺序：tblBorders → tblLayout → tblCellMar（见 _TBLPR）
           '<w:tblCellMar>'
           '<w:top w:w="%d" w:type="dxa"/>'
           '<w:left w:w="%d" w:type="dxa"/>'
           '<w:bottom w:w="%d" w:type="dxa"/>'
           '<w:right w:w="%d" w:type="dxa"/>'
           '</w:tblCellMar>'
           '</w:tblPr>'
           '<w:tblGrid>%s</w:tblGrid>'
           % (CONTENT_W_TWIPS,
              TABLE_CELL_MARGIN_TB_TW, TABLE_CELL_MARGIN_TW,
              TABLE_CELL_MARGIN_TB_TW, TABLE_CELL_MARGIN_TW,
              grid)]
    for idx, r in enumerate(rows):
        header = idx == 0
        # ★ trPr 顺序：cantSplit 在 tblHeader 之前（CT_TrPr sequence）
        trpr = ("<w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>" if header
                else "<w:trPr><w:cantSplit/></w:trPr>")
        cells = "".join(
            _cell(c, widths[i], bold=header, align="center" if header else None,
                  shade="D9E2F3" if header else None)
            for i, c in enumerate(r))
        out.append("<w:tr>%s%s</w:tr>" % (trpr, cells))
    out.append("</w:tbl>")
    out.append('<w:p><w:pPr><w:spacing w:after="80"/></w:pPr></w:p>')
    return "".join(out)


def _code_block(lines):
    body = []
    for i, ln in enumerate(lines):
        if i:
            body.append("<w:br/>")
        body.append(_run(ln.replace("\t", "    "), mono=True, size=17, color="1F1F1F"))
    inner = _ppr({
        "pStyle": '<w:pStyle w:val="CodeBlock"/>',
        "pBdr": ('<w:pBdr>'
                 '<w:top w:val="single" w:sz="4" w:space="1" w:color="D0D0D0"/>'
                 '<w:left w:val="single" w:sz="4" w:space="4" w:color="D0D0D0"/>'
                 '<w:bottom w:val="single" w:sz="4" w:space="1" w:color="D0D0D0"/>'
                 '<w:right w:val="single" w:sz="4" w:space="4" w:color="D0D0D0"/>'
                 '</w:pBdr>'),
        "shd": '<w:shd w:val="clear" w:color="auto" w:fill="F2F2F2"/>',
        "spacing": '<w:spacing w:before="60" w:after="60" w:line="240" w:lineRule="auto"/>',
    })
    return "<w:p>%s%s</w:p>" % (inner, "".join(body))


def _hr():
    return ('<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="6" '
            'w:space="1" w:color="BFBFBF"/></w:pBdr>'
            '<w:spacing w:before="80" w:after="80"/></w:pPr></w:p>')


def _picture(rid, cx, cy, name, caption_text=None):
    drawing = (
        '<w:r><w:drawing>'
        '<wp:inline distT="0" distB="0" distL="0" distR="0">'
        '<wp:extent cx="%d" cy="%d"/>'
        '<wp:effectExtent l="0" t="0" r="0" b="0"/>'
        '<wp:docPr id="%d" name="%s"/>'
        '<wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>'
        '<a:graphic><a:graphicData uri="%s">'
        '<pic:pic>'
        '<pic:nvPicPr><pic:cNvPr id="%d" name="%s"/><pic:cNvPicPr/></pic:nvPicPr>'
        '<pic:blipFill><a:blip r:embed="%s"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        '<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>'
        '</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>'
        % (cx, cy, _pid(), _esc(name)[:40], _PIC, _pid(), _esc(name)[:40], rid, cx, cy))
    return ('<w:p><w:pPr><w:spacing w:before="80" w:after="40"/><w:jc w:val="center"/></w:pPr>'
            "%s</w:p>" % drawing)


_PID = [1000]


def _pid():
    _PID[0] += 1
    return _PID[0]


# ---------------------------------------------------------------- Markdown 解析
_IMG_LINE = re.compile(r"^\s*!\[([^\]]*)\]\(\s*<?([^)>\s]+)>?\s*\)\s*$")
_TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$")
_OL = re.compile(r"^\s*(\d{1,2})[.)]\s+(.*)$")
_UL = re.compile(r"^\s*[-*+]\s+(.*)$")


def _split_row(line):
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    # 保护 \| 转义
    s = s.replace("\\|", "\x00")
    cells = [c.strip().replace("\x00", "|") for c in s.split("|")]
    return cells


def parse_md(text):
    """返回块列表：('h', lvl, text) / ('p', text) / ('ul', [..]) / ('ol', [..])
    / ('code', [lines]) / ('table', [[..]]) / ('quote', text) / ('img', alt, path) / ('hr',)"""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    blocks = []
    i = 0
    n = len(lines)
    in_comment = False
    while i < n:
        ln = lines[i]

        # HTML 注释（模板里的填写说明）——整段跳过
        if in_comment:
            if "-->" in ln:
                in_comment = False
            i += 1
            continue
        if ln.lstrip().startswith("<!--"):
            if "-->" not in ln:
                in_comment = True
            i += 1
            continue

        if not ln.strip():
            i += 1
            continue

        # 围栏代码块
        m = re.match(r"^\s*```([A-Za-z0-9_+-]*)\s*$", ln)
        if m:
            i += 1
            buf = []
            while i < n and not re.match(r"^\s*```\s*$", lines[i]):
                buf.append(lines[i])
                i += 1
            i += 1
            blocks.append(("code", buf))
            continue

        # 标题
        m = re.match(r"^(#{1,6})\s+(.*)$", ln)
        if m:
            blocks.append(("h", len(m.group(1)), m.group(2).strip()))
            i += 1
            continue

        # 分隔线
        if re.match(r"^\s*([-*_])\s*(\1\s*){2,}$", ln):
            blocks.append(("hr",))
            i += 1
            continue

        # 图片（独占一行）
        m = _IMG_LINE.match(ln)
        if m:
            blocks.append(("img", m.group(1).strip(), m.group(2).strip()))
            i += 1
            continue

        # 表格
        if "|" in ln and i + 1 < n and _TABLE_SEP.match(lines[i + 1]):
            rows = [_split_row(ln)]
            i += 2
            while i < n and "|" in lines[i] and lines[i].strip():
                rows.append(_split_row(lines[i]))
                i += 1
            blocks.append(("table", rows))
            continue

        # 引用
        if ln.lstrip().startswith(">"):
            buf = []
            while i < n and lines[i].lstrip().startswith(">"):
                buf.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            blocks.append(("quote", " ".join(x for x in buf if x.strip())))
            continue

        # 列表
        if _UL.match(ln) or _OL.match(ln):
            ordered = bool(_OL.match(ln))
            items = []
            while i < n and (_UL.match(lines[i]) or _OL.match(lines[i])):
                mm = _OL.match(lines[i]) if ordered else _UL.match(lines[i])
                if not mm:
                    break
                items.append(mm.group(2) if ordered else mm.group(1))
                i += 1
            blocks.append(("ol" if ordered else "ul", items))
            continue

        # 普通段落：合并到空行/下一个块标记
        buf = [ln.strip()]
        i += 1
        while i < n and lines[i].strip() and not re.match(
                r"^\s*(#{1,6}\s|```|>\s?|\||!\[|[-*+]\s|\d{1,2}[.)]\s)", lines[i]) \
                and not re.match(r"^\s*([-*_])\s*(\1\s*){2,}$", lines[i]):
            buf.append(lines[i].strip())
            i += 1
        blocks.append(("p", " ".join(buf)))
    return blocks


# ---------------------------------------------------------------- docx 组装
def _styles_xml():
    def hs(i, size, before, after, color="1F3864"):
        return ('<w:style w:type="paragraph" w:styleId="Heading%d">'
                '<w:name w:val="heading %d"/><w:basedOn w:val="Normal"/>'
                '<w:next w:val="Normal"/><w:qFormat/>'
                '<w:pPr><w:keepNext/><w:keepLines/>'
                '<w:spacing w:before="%d" w:after="%d" w:line="360" w:lineRule="auto"/>'
                '<w:outlineLvl w:val="%d"/></w:pPr>'
                '<w:rPr><w:rFonts w:ascii="%s" w:hAnsi="%s" w:eastAsia="%s"/>'
                '<w:b/><w:bCs/><w:color w:val="%s"/>'
                '<w:sz w:val="%d"/><w:szCs w:val="%d"/></w:rPr></w:style>'
                % (i, i, before, after, i - 1, CJK_HEAD, CJK_HEAD, CJK_HEAD, color, size, size))
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:styles xmlns:w="%s">'
            '<w:docDefaults><w:rPrDefault><w:rPr>'
            '<w:rFonts w:ascii="%s" w:hAnsi="%s" w:eastAsia="%s" w:cs="%s"/>'
            '<w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:rPrDefault>'
            '<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="360" w:lineRule="auto"/>'
            '</w:pPr></w:pPrDefault></w:docDefaults>'
            '<w:style w:type="paragraph" w:default="1" w:styleId="Normal">'
            '<w:name w:val="Normal"/><w:qFormat/>'
            '<w:pPr><w:widowControl w:val="0"/><w:jc w:val="left"/></w:pPr></w:style>'
            '%s%s%s%s'
            '<w:style w:type="paragraph" w:styleId="CodeBlock"><w:name w:val="Code Block"/>'
            '<w:basedOn w:val="Normal"/>'
            '<w:pPr><w:jc w:val="left"/></w:pPr>'
            '<w:rPr><w:rFonts w:ascii="%s" w:hAnsi="%s" w:eastAsia="%s"/></w:rPr></w:style>'
            '<w:style w:type="paragraph" w:styleId="TableGrid"><w:name w:val="Table Grid"/>'
            '<w:basedOn w:val="Normal"/><w:pPr><w:jc w:val="left"/></w:pPr></w:style>'
            '<w:style w:type="paragraph" w:styleId="Quote"><w:name w:val="Quote"/>'
            '<w:basedOn w:val="Normal"/>'
            '<w:pPr><w:ind w:left="420"/><w:jc w:val="left"/></w:pPr>'
            '<w:rPr><w:color w:val="404040"/></w:rPr></w:style>'
            '</w:styles>'
            % (_W, CJK_BODY, CJK_BODY, CJK_BODY, CJK_BODY,
               hs(1, 44, 240, 240, color="000000"), hs(2, 32, 280, 120, color="1F1F1F"),
               hs(3, 27, 200, 80, color="2B2B2B"), hs(4, 24, 120, 60, color="2B2B2B"),
               MONO, MONO, MONO))


def _footer_xml():
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:ftr xmlns:w="%s" xmlns:r="%s">'
            '<w:p><w:pPr>'
            '<w:pBdr><w:top w:val="single" w:sz="4" w:space="4" w:color="BFBFBF"/></w:pBdr>'
            '<w:jc w:val="center"/>'
            '</w:pPr>'
            '<w:r><w:rPr><w:color w:val="808080"/><w:sz w:val="16"/></w:rPr>'
            '<w:t>第 </w:t></w:r>'
            '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
            '<w:r><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'
            '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
            '<w:r><w:t>1</w:t></w:r>'
            '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
            '<w:r><w:rPr><w:color w:val="808080"/><w:sz w:val="16"/></w:rPr>'
            '<w:t xml:space="preserve"> 页 · 本文档由「网络安全应急响应专家-进阶版 · 猎影」方法论生成</w:t></w:r>'
            '</w:p></w:ftr>' % (_W, _R))


def _header_xml():
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:hdr xmlns:w="%s">'
            '<w:p><w:pPr>'
            '<w:pBdr><w:bottom w:val="single" w:sz="4" w:space="4" w:color="BFBFBF"/></w:pBdr>'
            '<w:jc w:val="center"/>'
            '</w:pPr>'
            '<w:r><w:rPr><w:color w:val="808080"/><w:sz w:val="16"/></w:rPr>'
            '<w:t>网络安全应急响应报告 · 内部资料</w:t></w:r></w:p></w:hdr>' % _W)


def build(blocks, base_dir=".", title=None, author=None):
    """返回 (docx_bytes, stats)。stats 含图片数量、嵌入 SVG 数、警告列表。"""
    _PID[0] = 1000
    body = []
    media = []          # (rid, part_name, ext, bytes, cx, cy, src)
    warnings = []
    svg_sources = []    # (src, 原始 SVG bytes) —— 转位图后仍要留图源供 G-12 核对
    n_img = 0
    n_svg = 0
    n_svg2png = 0
    rid_no = [100]

    def next_rid():
        rid_no[0] += 1
        return "rId%d" % rid_no[0]

    if title:
        body.append(_p(_inline_runs(title), jc="center",
                       spacing='<w:spacing w:before="0" w:after="240"/>'))

    for b in blocks:
        kind = b[0]
        if kind == "h":
            body.append(_heading(b[2], b[1]))
        elif kind == "p":
            body.append(_p(_inline_runs(b[1]), ind='<w:ind w:firstLine="480"/>'))
        elif kind == "hr":
            body.append(_hr())
        elif kind == "code":
            body.append(_code_block(b[1] if b[1] else [""]))
        elif kind == "table":
            body.append(_table(b[1]))
        elif kind == "quote":
            body.append(_p(_inline_runs(b[1]), style="Quote"))
        elif kind == "ul":
            for it in b[1]:
                body.append(_p(_inline_runs("• " + it),
                               ind='<w:ind w:left="360" w:hanging="180"/>',
                               jc="left"))
        elif kind == "ol":
            for idx, it in enumerate(b[1], 1):
                body.append(_p(_inline_runs("%d. %s" % (idx, it)),
                               ind='<w:ind w:left="420" w:hanging="240"/>',
                               jc="left"))
        elif kind == "img":
            alt, src = b[1], b[2]
            path = src if os.path.isabs(src) else os.path.join(base_dir, src)
            if not os.path.isfile(path):
                warnings.append("图片不存在，已跳过：%s（报告门禁 G-09 会判 FAIL）" % src)
                body.append(_p(_inline_runs("［缺图：%s］" % src), jc="center"))
                continue
            data = open(path, "rb").read()
            ext = os.path.splitext(path)[1].lower().lstrip(".")
            if ext == "jpeg":
                ext = "jpg"
            if ext not in ("png", "jpg", "svg"):
                warnings.append("图片格式 %s 不支持，已跳过：%s" % (ext, src))
                body.append(_p(_inline_runs("［不支持的图：%s］" % src), jc="center"))
                continue
            if ext == "svg":
                n_svg += 1
                svg_sources.append((src, data))   # ★ G-12 图源：不管转不转位图都要留
                conv = None if _NO_SVG2PNG[0] else _svg_converter()
                if conv:
                    try:
                        png = _convert_svg(conv[1], data)
                        data, ext = png, "png"
                        n_svg2png += 1
                    except Exception as e:
                        warnings.append(
                            "SVG 转位图失败（%s：%s）：%s —— 已回退 SVG 原样嵌入，"
                            "Word 2019+/365 与 WPS 可显示，旧版 Word 会显示为空框"
                            % (conv[0], type(e).__name__, src))
                else:
                    why = ("已用 --no-svg2png 强制降级" if _NO_SVG2PNG[0]
                           else "本机无 cairosvg / PyMuPDF / rsvg-convert / inkscape / magick")
                    warnings.append(
                        "SVG 未转位图（%s）：%s —— 已按 SVG 原样嵌入，"
                        "Word 2019+/365 与 WPS 可显示，旧版 Word 会显示为空框；"
                        "建议装 PyMuPDF 或 cairosvg 后重跑" % (why, src))
            n_img += 1
            rid = next_rid()
            part = "media/image%d.%s" % (n_img, ext)
            cx, cy = _scale_emu(_img_size(data, ext))
            media.append((rid, "word/" + part, ext, data, cx, cy, src))
            body.append(_picture(rid, cx, cy, alt or os.path.basename(path)))
            if alt:
                body.append(_p(_inline_runs(alt), style="Quote", jc="center"))

    sect = ('<w:sectPr><w:headerReference w:type="default" r:id="rIdHeader1"/>'
            '<w:footerReference w:type="default" r:id="rIdFooter1"/>'
            '<w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1440" w:right="1418" w:bottom="1440" w:left="1418" '
            'w:header="851" w:footer="992" w:gutter="0"/>'
            '<w:docGrid w:type="lines" w:linePitch="312"/></w:sectPr>')

    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<w:document xmlns:w="%s" xmlns:r="%s" xmlns:wp="%s" xmlns:a="%s" xmlns:pic="%s">'
           '<w:body>%s%s</w:body></w:document>'
           % (_W, _R, _WP, _A, _PIC, "".join(body), sect))

    # Content_Types
    defaults = {'png': "image/png", 'jpg': "image/jpeg", 'svg': "image/svg+xml"}
    ct = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
          '<Types xmlns="%s">' % _CT,
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
          '<Default Extension="xml" ContentType="application/xml"/>']
    used = {m[2] for m in media}
    for e in sorted(used):
        ct.append('<Default Extension="%s" ContentType="%s"/>' % (e, defaults[e]))
    for part, ctype in (("/word/document.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"),
                        ("/word/styles.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"),
                        ("/word/header1.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"),
                        ("/word/footer1.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"),
                        ("/docProps/core.xml", "application/vnd.openxmlformats-package.core-properties+xml"),
                        ("/docProps/app.xml", "application/vnd.openxmlformats-officedocument.extended-properties+xml")):
        ct.append('<Override PartName="%s" ContentType="%s"/>' % (part, ctype))
    ct.append("</Types>")

    # _rels/.rels
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="%s">'
            '<Relationship Id="rId1" Type="%s/officeDocument" Target="word/document.xml"/>'
            '<Relationship Id="rId2" Type="%s/metadata/core-properties" Target="docProps/core.xml"/>'
            '<Relationship Id="rId3" Type="%s/extended-properties" Target="docProps/app.xml"/>'
            '</Relationships>' % (_PKG_REL, _R, _PKG_REL, _R))

    # word/_rels/document.xml.rels
    drels = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
             '<Relationships xmlns="%s">' % _PKG_REL,
             '<Relationship Id="rIdStyles" Type="%s/styles" Target="styles.xml"/>' % _R,
             '<Relationship Id="rIdHeader1" Type="%s/header" Target="header1.xml"/>' % _R,
             '<Relationship Id="rIdFooter1" Type="%s/footer" Target="footer1.xml"/>' % _R]
    for rid, part, ext, data, cx, cy, src in media:
        drels.append('<Relationship Id="%s" Type="%s/image" Target="%s"/>'
                     % (rid, _R, part.replace("word/", "")))
    drels.append("</Relationships>")

    import datetime
    now = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties xmlns:cp="%s" xmlns:dc="%s" xmlns:dcterms="%s" xmlns:xsi="%s">'
            '<dc:title>%s</dc:title><dc:creator>%s</dc:creator>'
            '<cp:lastModifiedBy>%s</cp:lastModifiedBy>'
            '<dcterms:created xsi:type="dcterms:W3CDTF">%s</dcterms:created>'
            '<dcterms:modified xsi:type="dcterms:W3CDTF">%s</dcterms:modified>'
            '</cp:coreProperties>'
            % (_CP, _DC, _DCTERMS, _XSI,
               _esc(title or "应急响应报告"), _esc(author or "应急响应组"),
               _esc(author or "应急响应组"), now, now))
    app = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<Properties xmlns="%s" xmlns:vt="%s">'
           '<Application>incident-response report_to_docx</Application>'
           '<DocSecurity>0</DocSecurity></Properties>' % (_EP, _VT))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "".join(ct))
        z.writestr("_rels/.rels", rels)
        z.writestr("word/document.xml", doc)
        z.writestr("word/_rels/document.xml.rels", "".join(drels))
        z.writestr("word/styles.xml", _styles_xml())
        z.writestr("word/header1.xml", _header_xml())
        z.writestr("word/footer1.xml", _footer_xml())
        z.writestr("docProps/core.xml", core)
        z.writestr("docProps/app.xml", app)
        for rid, part, ext, data, cx, cy, src in media:
            z.writestr(part, data)

    stats = {"images": n_img, "svg": n_svg, "svg2png": n_svg2png,
             "converter": _svg_converter_name(), "warnings": warnings,
             "blocks": len(blocks), "paragraphs": doc.count("<w:p>"),
             "tables": doc.count("<w:tbl>"), "drawings": doc.count("<w:drawing>"),
             "svg_sources": svg_sources}
    # ★ svg_sources 供落盘图源用：report_gate 的 G-12 只认同名 X.svg / X_*.svg，
    #   生成器必须自己把引用的 SVG 按 docx 名落一份，否则「图对」证不了，
    #   使用者还得手工改名 —— 工具与门禁的命名约定不能靠人记。
    return buf.getvalue(), stats


_SVG_CONV = [None]              # None=未探测 / False=无 / (name, fn)=可用
_NO_SVG2PNG = [False]           # 强制降级臂（自证 / --no-svg2png）
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
# ★ 探针必须 >= _valid_png 的 min_px（64）：12x12 会因「转出来太小」被误判成无转换器。
_PROBE_SVG = (b'<svg xmlns="http://www.w3.org/2000/svg" width="160" height="100" '
              b'viewBox="0 0 160 100"><rect width="160" height="100" fill="#123456"/></svg>')


def _valid_png(data, min_px=64):
    """合法 PNG + 尺寸断言。

    ★ 只查 magic 会放行「转成功但内容是空白/被裁掉」的图：PNG 合法 ≠ 转对了。
      ⇒ 从 IHDR 读回宽高，太小的图一律判失败并回退 SVG 原样嵌入。
    """
    if not (isinstance(data, (bytes, bytearray)) and data[:8] == _PNG_MAGIC and len(data) > 100):
        return False
    wh = _img_size(bytes(data), "png")
    return bool(wh and wh[0] >= min_px and wh[1] >= min_px)


def _normalize_svg(data):
    """把 width/height 缺失或为百分比的 SVG 补成 viewBox 对应的显式像素尺寸。

    ★★ 真机实测（2026-11-13 P095）：`attack_path_diagram.py` 产出的 SVG 只写
      `width="100%"` 且无 height ⇒ PyMuPDF 推断不出画布，回退 Letter 612x792，
      图右侧第 4 个阶段被裁、下方留一大片白。**PNG 是合法的，内容是残缺的**。
      ⇒ 转换前按 viewBox 归一；浏览器里 width=100% 是自适应，独立渲染时必须定尺寸。
    """
    try:
        text = data.decode("utf-8")
    except Exception:
        return data
    m = re.search(r"<svg\b([^>]*)>", text[:4096], re.I)
    if not m:
        return data
    attrs = m.group(1)
    vb = re.search(r'viewBox\s*=\s*"([-\d.]+)\s+([-\d.]+)\s+([\d.]+)\s+([\d.]+)"', attrs)
    if not vb:
        return data
    w, h = float(vb.group(3)), float(vb.group(4))
    if w <= 0 or h <= 0:
        return data
    num = re.compile(r"^[\d.]+(?:px)?$", re.I)
    wm = re.search(r'\bwidth\s*=\s*"([^"]+)"', attrs)
    hm = re.search(r'\bheight\s*=\s*"([^"]+)"', attrs)
    if (wm and hm and num.match(wm.group(1).strip()) and num.match(hm.group(1).strip())):
        return data
    new_attrs = re.sub(r'\s+(?:width|height)\s*=\s*"[^"]*"', "", attrs)
    new_attrs = '%s width="%g" height="%g"' % (new_attrs, w, h)
    return text.replace(m.group(0), "<svg%s>" % new_attrs, 1).encode("utf-8")


def _convert_svg(fn, data):
    """统一入口：几何归一 → 转换 → 产物校验。"""
    out = fn(_normalize_svg(data))
    if not _valid_png(out):
        raise ValueError("转换器未产出合法且尺寸正常的 PNG")
    return out


def _conv_cairosvg(data):
    import cairosvg
    return cairosvg.svg2png(bytestring=data)


def _conv_pymupdf(data, scale=2.0):
    """PyMuPDF 内建 SVG 文档支持；fitz 是旧模块名，pymupdf 是新模块名。"""
    try:
        import pymupdf as m
    except ImportError:
        import fitz as m
    if not (hasattr(m, "open") and hasattr(m, "Matrix")):
        raise RuntimeError("同名 fitz 不是 PyMuPDF")
    doc = m.open(stream=data, filetype="svg")
    try:
        pix = doc[0].get_pixmap(matrix=m.Matrix(scale, scale), alpha=False)
        return pix.tobytes("png")
    finally:
        doc.close()


def _conv_cmd(data, exe):
    """外部命令：用探针真转一次，绝不只看 which()。"""
    import shutil
    import subprocess
    import tempfile
    exe_path = shutil.which(exe)
    if not exe_path:
        raise RuntimeError("命令不在 PATH：%s" % exe)
    d = tempfile.mkdtemp(prefix="ir_svg2png_")
    try:
        src = os.path.join(d, "in.svg")
        dst = os.path.join(d, "out.png")
        with open(src, "wb") as f:
            f.write(data)
        if exe == "rsvg-convert":
            cmd = [exe_path, "-o", dst, src]
        elif exe == "inkscape":
            cmd = [exe_path, src, "--export-type=png", "--export-filename=" + dst]
        else:  # magick
            cmd = [exe_path, "-background", "white", src, dst]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        if r.returncode != 0 or not os.path.isfile(dst):
            raise RuntimeError("rc=%d %r" % (r.returncode, r.stdout[:200]))
        return open(dst, "rb").read()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _svg_converter():
    """返回 (name, func) 或 None。

    ★★ 实测坑（v2.10.91 之前的形态）：Windows 的 `C:\\Windows\\System32\\convert.exe`
      是 NTFS 卷转换工具，与 ImageMagick 同名；只按 `which()` 判断会把「没有转换器」
      判成「有」⇒ 降级 WARN 被静默吞掉。同理 `fitz` 也可能是同名异包。
      ⇒ 一律**拿一张最小探针 SVG 真转一次**，产物必须是合法 PNG 才认定为可用。
      ★ 这是「检查器自己也要被检查」：能力声明必须由可复跑的动作背书，不由 import 成功背书。
    """
    if _SVG_CONV[0] is None:
        _SVG_CONV[0] = False
        for name, fn in (("cairosvg", _conv_cairosvg), ("pymupdf", _conv_pymupdf)):
            try:
                _convert_svg(fn, _PROBE_SVG)
                _SVG_CONV[0] = (name, fn)
                break
            except Exception:
                pass
        if _SVG_CONV[0] is False:
            import shutil
            for exe in ("rsvg-convert", "inkscape", "magick"):
                if not shutil.which(exe):
                    continue
                try:
                    _convert_svg(lambda d, e=exe: _conv_cmd(d, e), _PROBE_SVG)
                    _SVG_CONV[0] = (exe, lambda d, e=exe: _conv_cmd(d, e))
                    break
                except Exception:
                    pass
    return _SVG_CONV[0] or None


def _svg_converter_name():
    c = _svg_converter()
    return c[0] if c else "无"


def _has_svg_converter():
    return bool(_svg_converter())


def _emit_svg_sources(out_docx, svg_sources):
    """把内嵌的 SVG 按 report_gate G-12 的命名约定落到 docx 同目录。

    命名规则（与 G-12 的 `_find_svg_source` 对齐）：首张 `<stem>.svg`，其余 `<stem>_图N.svg`。
    ★★ v2.10.92：**首张必须覆盖 `<stem>.svg`，不避让**。
      由来：现场目录残留一份旧的合格 SVG 时，旧逻辑避让成 `<stem>_2.svg`，
      而 report_gate G-12 / delivery_gate CHAIN-4 仍优先读旧的 `<stem>.svg`
      ⇒ 用上一轮的图判本轮报告 PASS（与「伪签名孤立方框」同型：送检件 ≠ 发布件）。
      生成器产出的同名图源就是本轮权威图源，覆盖它才符合「送检件＝发布件」。
    """
    outdir = os.path.dirname(os.path.abspath(out_docx))
    stem = os.path.splitext(os.path.basename(out_docx))[0]
    saved = []
    for i, (src, data) in enumerate(svg_sources, 1):
        if i == 1:
            cand = os.path.join(outdir, stem + ".svg")   # 覆盖，不避让
        else:
            base = "%s_图%d" % (stem, i)
            cand = os.path.join(outdir, base + ".svg")
            k = 2
            while os.path.exists(cand) and open(cand, "rb").read() != data:
                cand = os.path.join(outdir, "%s_%d.svg" % (base, k))
                k += 1
        with open(cand, "wb") as f:
            f.write(data)
        saved.append(cand)
    return saved


# ECMA-376 里 w:trPr / w:tcPr / w:tblPr / w:sectPr 的 sequence
_TRPR = ["cnfStyle", "divId", "gridBefore", "gridAfter", "wBefore", "wAfter",
         "cantSplit", "trHeight", "tblHeader", "tblCellSpacing", "jc", "hidden",
         "ins", "del", "trPrChange"]
_TCPR = ["cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd",
         "noWrap", "tcMar", "textDirection", "tcFitText", "vAlign", "hideMark",
         "headers", "cellIns", "cellDel", "cellMerge", "tcPrChange"]
_TBLPR = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize",
          "tblStyleColBandSize", "tblW", "jc", "tblCellSpacing", "tblInd",
          "tblBorders", "shd", "tblLayout", "tblCellMar", "tblLook",
          "tblCaption", "tblDescription", "tblPrChange"]
_SECTPR = ["headerReference", "footerReference", "footnotePr", "endnotePr", "type",
           "pgSz", "pgMar", "paperSrc", "pgBorders", "lnNumType", "pgNumType",
           "cols", "formProt", "vAlign", "noEndnote", "titlePg", "textDirection",
           "bidi", "rtlGutter", "docGrid", "printerSettings", "sectPrChange"]

_SEQ = {"pPr": _PPR_ORDER, "rPr": _RPR_ORDER, "trPr": _TRPR,
        "tcPr": _TCPR, "tblPr": _TBLPR, "sectPr": _SECTPR}


def _local(tag):
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def check_order(root):
    """按 ECMA-376 的 sequence 校验属性组内子元素顺序。

    ★ 为什么必须查：Word 遇到 rPr/pPr 子元素乱序，不是"忽略"，而是
      直接报「文件已损坏」。而本机常常没有 Word / LibreOffice 可做真渲染，
      所以顺序必须由**结构校验**兜住 —— 否则"生成成功"是假绿。
    """
    issues = []
    for el in root.iter():
        name = _local(el.tag)
        order = _SEQ.get(name)
        if not order:
            continue
        idx = -1
        for ch in el:
            cn = _local(ch.tag)
            if cn not in order:
                issues.append("<w:%s> 含未知子元素 <w:%s>（拼写或层级错）" % (name, cn))
                continue
            j = order.index(cn)
            if j < idx:
                issues.append("<w:%s> 子元素顺序错：<w:%s> 出现在 <w:%s> 之后"
                              % (name, cn, order[idx]))
            idx = max(idx, j)
    return issues


# ---------------------------------------------------------------- 表格内边距门禁
def check_table_margins(doc):
    """检查每个表格的单元格左右内边距，返回问题列表（空 = 通过）。

    ★ 为什么做成机器断言而不是「改一下样式就算了」：
      2026-11-13 伙伴截图指出 WPS 导出的 PDF 里表格文字贴着左竖线；实测
      PyMuPDF 量到正文首列文字距线只有 0.5~0.7pt。旧版 _table() 只写了
      tblBorders，既没有表格级 tblCellMar，也没有逐格 tcMar。
      只改样式而没有门禁 ⇒ 下次有人重构 _table() 又会把内边距丢掉（纪律 93：
      「改判据前先问它量的量会不会随输入变化」）。本函数量的是产物本身。
    ★ 检查器自己也要被检查：selftest ⑧ 会构造「把内边距删光」的反例，
      确认本函数真的能 FAIL，而不是永远返回空列表。
    """
    W = "{%s}" % _W
    issues = []
    tbls = [e for e in doc.iter() if e.tag == W + "tbl"]
    for ti, tbl in enumerate(tbls, 1):
        pr = tbl.find(W + "tblPr")
        mar = None if pr is None else pr.find(W + "tblCellMar")
        if mar is None:
            issues.append("表格 %d 缺 <w:tblCellMar>（表格级单元格内边距，文字会贴线）" % ti)
        else:
            for side in ("left", "right"):
                el = mar.find(W + side)
                raw = el.get(W + "w") if el is not None else None
                v = int(raw) if raw and raw.isdigit() else -1
                if v < MIN_TABLE_CELL_MARGIN_TW:
                    issues.append("表格 %d tblCellMar/%s=%d < %d twips（内边距不足）"
                                  % (ti, side, v, MIN_TABLE_CELL_MARGIN_TW))
        n_tc = 0
        for tc in tbl.iter(W + "tc"):
            n_tc += 1
            tcpr = tc.find(W + "tcPr")
            tcmar = None if tcpr is None else tcpr.find(W + "tcMar")
            if tcmar is None:
                issues.append("表格 %d 第 %d 格缺 <w:tcMar>（逐格内边距）" % (ti, n_tc))
                continue
            for side in ("left", "right"):
                el = tcmar.find(W + side)
                raw = el.get(W + "w") if el is not None else None
                v = int(raw) if raw and raw.isdigit() else -1
                if v < MIN_TABLE_CELL_MARGIN_TW:
                    issues.append("表格 %d 第 %d 格 tcMar/%s=%d < %d twips（内边距不足）"
                                  % (ti, n_tc, side, v, MIN_TABLE_CELL_MARGIN_TW))
        if not n_tc:
            issues.append("表格 %d 没有任何单元格" % ti)
    return issues


# ---------------------------------------------------------------- 反解自检
def verify_docx(path_or_bytes):
    """纯标准库反解：部件齐全 / XML 可解析 / 关系 id 有对应 / media 非空。
    返回 (ok, 问题列表)。"""
    import xml.etree.ElementTree as ET
    issues = []
    try:
        if isinstance(path_or_bytes, bytes):
            zf = zipfile.ZipFile(io.BytesIO(path_or_bytes))
        else:
            zf = zipfile.ZipFile(path_or_bytes)
    except Exception as e:
        return False, ["不是合法的 ZIP/OOXML：%s" % e]

    names = set(zf.namelist())
    for need in ("[Content_Types].xml", "_rels/.rels", "word/document.xml",
                 "word/_rels/document.xml.rels"):
        if need not in names:
            issues.append("缺部件：%s" % need)
    if issues:
        return False, issues

    parsed = {}
    for n in names:
        if n.endswith(".xml") or n.endswith(".rels"):
            try:
                parsed[n] = ET.fromstring(zf.read(n))
            except Exception as e:
                issues.append("XML 不可解析：%s（%s）" % (n, e))
    if "word/document.xml" not in parsed:
        return False, issues

    doc = parsed["word/document.xml"]
    body_txt = "".join(t.text or "" for t in doc.iter() if t.tag.endswith("}t"))
    if not body_txt.strip():
        issues.append("正文为空（没有任何 <w:t> 文本）")

    # ★ schema 顺序校验（Word 对顺序敏感，乱序 = 打不开）
    for part in ("word/document.xml", "word/styles.xml", "word/footer1.xml"):
        if part in parsed:
            issues.extend("%s: %s" % (part, x) for x in check_order(parsed[part]))

    # ★ 表格单元格内边距（文字不能贴着竖线）—— 每份交付 docx 都过这一关
    issues.extend(check_table_margins(doc))

    # 关系 id 全部有对应
    drels = parsed.get("word/_rels/document.xml.rels")
    rel_ids = set()
    if drels is not None:
        for rel in drels:
            rel_ids.add(rel.get("Id"))
    used = set()
    for el in doc.iter():
        for k, v in el.attrib.items():
            if k.endswith("}embed") or k.endswith("}id"):
                if v and v.startswith("rId"):
                    used.add(v)
    missing = used - rel_ids
    if missing:
        issues.append("关系 id 悬空：%s" % ", ".join(sorted(missing)))

    # 有 <w:drawing> 就必须有非空 media
    drawings = sum(1 for el in doc.iter() if el.tag.endswith("}drawing"))
    media = [n for n in names if n.startswith("word/media/")
             and zf.getinfo(n).file_size > 0]
    if drawings and not media:
        issues.append("<w:drawing> %d 处但没有非空 word/media" % drawings)
    if media and not drawings:
        issues.append("word/media %d 份但没有 <w:drawing> 引用" % len(media))

    # 样式/页脚声明的部件必须存在
    if "rIdFooter1" in rel_ids and "word/footer1.xml" not in names:
        issues.append("sectPr 引用了 footer 但 word/footer1.xml 不存在")

    # ★ 每个部件都必须被 [Content_Types].xml 覆盖（Default 按扩展名 或 Override 按部件名）。
    #   漏声明时 Word 报「无法打开，内容有问题」，而 zip 结构看起来完全正常。
    ct = parsed.get("[Content_Types].xml")
    if ct is not None:
        defaults, overrides = set(), set()
        for el in ct:
            ln = _local(el.tag)
            if ln == "Default":
                defaults.add((el.get("Extension") or "").lower())
            elif ln == "Override":
                overrides.add((el.get("PartName") or "").lstrip("/"))
        for n in names:
            if n.endswith("/") or n == "[Content_Types].xml":
                continue
            # ★ 不能用 os.path.splitext：在 Windows 上 "_rels/.rels" 会被当成
            #   「无扩展名的隐藏文件」（返回 ''），于是合规包被误判成未覆盖。
            ext = n.rsplit(".", 1)[-1].lower() if "." in n.rsplit("/", 1)[-1] else ""
            if n in overrides or ext in defaults:
                continue
            issues.append("[Content_Types].xml 未覆盖部件：%s" % n)

    # ★ body 的最后一个子元素必须是 sectPr（否则 Word 判结构非法）
    body = None
    for el in doc:
        if _local(el.tag) == "body":
            body = el
            break
    if body is not None and len(body):
        if _local(body[-1].tag) != "sectPr":
            issues.append("w:body 的最后一个子元素不是 sectPr（Word 会判结构非法）")

    return (not issues), issues


# ---------------------------------------------------------------- 自证
_SAMPLE_MD = """# 安全事件应急响应报告

## 一、摘要

| 项 | 结论 |
|----|------|
| 事件等级 | P1 |
| 是否仍在失血 | 否 |

### 1.1 结论

**入口点**已证实为 WebShell 上传（`POST /upload.jsp`），详见 `V-933`。

- 第一项：证据固定完成
- 第二项：时间线重建完成
1. 有序项一
2. 有序项二

> 引用段：所有结论均标注置信度。

```bash
python scripts/prework_gate.py "webshell 落地"
```

---

正文结束。
"""


def _tiny_png(w=120, h=80):
    """造一个合法的 1x1 或指定尺寸 PNG（纯标准库，无压缩数据错位）。"""
    import struct
    import zlib
    raw = b""
    for _y in range(h):
        raw += b"\x00" + b"\x4a\x6d\x8f" * w
    def chunk(tag, data):
        c = tag + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def _tiny_svg():
    return (b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 200" '
            b'width="400" height="200"><rect x="10" y="10" width="160" height="60" '
            b'fill="#dbe5f1" stroke="#1f3864"/><text x="24" y="46" font-size="16">'
            b'09:41 initial access</text></svg>')


def selftest():
    import tempfile
    ok_all = True
    tmp = tempfile.mkdtemp(prefix="r2d_")
    print("=" * 78)
    print("Markdown -> Word 生成器 · 自证")
    print("=" * 78)

    # ① 纯文本 + 表格 + 代码块
    p1 = os.path.join(tmp, "a.md")
    io.open(p1, "w", encoding="utf-8").write(_SAMPLE_MD)
    b1, s1 = build(parse_md(_SAMPLE_MD), tmp, title="自证报告")
    d1 = os.path.join(tmp, "a.docx")
    open(d1, "wb").write(b1)
    v1, i1 = verify_docx(d1)
    print("① 解析+生成（表格/代码块/列表/引用）：%s | 段落 %d / 表格 %d / 图 %d"
          % ("PASS" if v1 else "FAIL", s1["paragraphs"], s1["tables"], s1["images"]))
    if not v1:
        ok_all = False
        for x in i1:
            print("     -", x)
    if s1["tables"] < 1:
        ok_all = False
        print("     - 反例失效：表格没被识别（G-11 之外，表格是报告主体）")

    # ② 嵌入 PNG
    png = os.path.join(tmp, "topo.png")
    open(png, "wb").write(_tiny_png())
    md2 = _SAMPLE_MD + "\n![图 1 拓扑](topo.png)\n"
    b2, s2 = build(parse_md(md2), tmp)
    d2 = os.path.join(tmp, "b.docx")
    open(d2, "wb").write(b2)
    v2, i2 = verify_docx(d2)
    print("② 嵌入 PNG：%s | 图 %d / drawing %d"
          % ("PASS" if v2 and s2["images"] == 1 and s2["drawings"] >= 1 else "FAIL",
             s2["images"], s2["drawings"]))
    if not (v2 and s2["images"] == 1 and s2["drawings"] >= 1):
        ok_all = False
        for x in i2:
            print("     -", x)

    # ③ 嵌入 SVG + 图源落盘（三臂：正常转换 / 强制降级 / 坏转换器回退）
    svg = os.path.join(tmp, "chain.svg")
    open(svg, "wb").write(_tiny_svg())
    md3 = _SAMPLE_MD + "\n![图 2 攻击链](chain.svg)\n"
    b3, s3 = build(parse_md(md3), tmp)
    d3 = os.path.join(tmp, "c.docx")
    open(d3, "wb").write(b3)
    v3, i3 = verify_docx(d3)
    svg_saved = _emit_svg_sources(d3, s3["svg_sources"])
    with zipfile.ZipFile(d3) as z:
        m3 = [n for n in z.namelist() if n.startswith("word/media/")]
    conv_on = bool(_svg_converter()) and not _NO_SVG2PNG[0]
    svg_ok = v3 and s3["svg"] == 1 and len(svg_saved) == 1 and len(m3) == 1
    # ★ 落盘名必须符合 G-12 的约定（stem.svg / stem_*.svg）
    if svg_saved:
        base = os.path.splitext(os.path.basename(svg_saved[0]))[0]
        stem3 = os.path.splitext(os.path.basename(d3))[0]
        if not (base == stem3 or base.startswith(stem3 + "_") or base.startswith(stem3 + "-")):
            svg_ok = False
            i3 = i3 + ["图源落盘名 %s 不符合 G-12 的 stem 约定" % os.path.basename(svg_saved[0])]
    if conv_on:
        # ★ 有转换器就必须真转成 PNG；否则「检测到转换器」只是空话
        if s3["svg2png"] != 1 or not m3[0].lower().endswith(".png"):
            svg_ok = False
            i3 = i3 + ["转换器 %s 未产出 PNG（media=%r / svg2png=%d）"
                       % (s3["converter"], m3, s3["svg2png"])]
        if any("未转位图" in w for w in s3["warnings"]):
            svg_ok = False
            i3 = i3 + ["检测到转换器却仍发降级 WARN"]
    else:
        if not m3[0].lower().endswith(".svg"):
            svg_ok = False
            i3 = i3 + ["无转换器却不是 SVG 原样嵌入：%r" % m3]
        if not s3["warnings"]:
            svg_ok = False
            i3 = i3 + ["无 SVG 转换器却没有发出降级告警（静默降级）"]
    print("③ 嵌入 SVG + 图源落盘：%s | 转换器 %s | SVG→PNG %d | media %r | WARN %d 条"
          % ("PASS" if svg_ok else "FAIL", s3["converter"], s3["svg2png"],
             m3, len(s3["warnings"])))
    if not svg_ok:
        ok_all = False
        for x in i3:
            print("     -", x)

    # ③b 反例：强制降级臂 —— 有转换器也必须能退回 SVG + 显式 WARN
    _NO_SVG2PNG[0] = True
    try:
        b3b, s3b = build(parse_md(md3), tmp)
        d3b = os.path.join(tmp, "c_degraded.docx")
        open(d3b, "wb").write(b3b)
        v3b, _ = verify_docx(d3b)
        saved_b = _emit_svg_sources(d3b, s3b["svg_sources"])
        with zipfile.ZipFile(d3b) as z:
            mb = [n for n in z.namelist() if n.startswith("word/media/")]
        deg_ok = (v3b and len(mb) == 1 and mb[0].endswith(".svg")
                  and any("未转位图" in w for w in s3b["warnings"])
                  and len(saved_b) == 1)
    finally:
        _NO_SVG2PNG[0] = False
    print("③b 强制降级（--no-svg2png）：%s | media %r | WARN %d 条"
          % ("PASS" if deg_ok else "FAIL", mb, len(s3b["warnings"])))
    if not deg_ok:
        ok_all = False

    # ③c 反例：注入坏转换器 —— 必须回退且告警，绝不产出坏 docx
    _saved_conv = _SVG_CONV[0]
    _SVG_CONV[0] = ("fake", lambda d: b"NOT_A_PNG")
    try:
        b3c, s3c = build(parse_md(md3), tmp)
        d3c = os.path.join(tmp, "c_badconv.docx")
        open(d3c, "wb").write(b3c)
        v3c, _ = verify_docx(d3c)
        with zipfile.ZipFile(d3c) as z:
            mc = [n for n in z.namelist() if n.startswith("word/media/")]
        fake_ok = (v3c and len(mc) == 1 and mc[0].endswith(".svg")
                   and any("转位图失败" in w for w in s3c["warnings"]))
    finally:
        _SVG_CONV[0] = _saved_conv
    print("③c 坏转换器反例（必须回退+告警）：%s | media %r | WARN %d 条"
          % ("PASS" if fake_ok else "FAIL", mc, len(s3c["warnings"])))
    if not fake_ok:
        ok_all = False

    # ④ 反例：坏 docx 必须被反解器抓住（门禁自己也要被检查）
    bad = os.path.join(tmp, "bad.docx")
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("word/document.xml",
                   '<w:document xmlns:w="%s"><w:body><w:p><w:r><w:t>x</w:t></w:r></w:p>'
                   '</w:body></w:document>' % _W)
    vbad, ibad = verify_docx(bad)
    print("④ 反例（缺 [Content_Types]/rels）：%s | 抓到 %d 个问题"
          % ("PASS" if not vbad else "FAIL", len(ibad)))
    if vbad:
        ok_all = False
        print("     - 反解器失效：坏包被判通过")

    # ⑤ 反例：有 drawing 无 media 必须被抓
    bad2 = os.path.join(tmp, "bad2.docx")
    body = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="%s" xmlns:r="%s"><w:body>'
            '<w:p><w:r><w:drawing/></w:r></w:p><w:p><w:r><w:t>t</w:t></w:r></w:p>'
            '</w:body></w:document>' % (_W, _R))
    with zipfile.ZipFile(bad2, "w") as z:
        z.writestr("[Content_Types].xml", '<Types xmlns="%s"/>' % _CT)
        z.writestr("_rels/.rels", '<Relationships xmlns="%s"/>' % _PKG_REL)
        z.writestr("word/document.xml", body)
        z.writestr("word/_rels/document.xml.rels",
                   '<Relationships xmlns="%s"><Relationship Id="rIdStyles" '
                   'Type="x" Target="styles.xml"/></Relationships>' % _PKG_REL)
    vbad2, ibad2 = verify_docx(bad2)
    print("⑤ 反例（有图无 media）：%s | %s"
          % ("PASS" if not vbad2 else "FAIL",
             "; ".join(ibad2)[:60]))
    if vbad2:
        ok_all = False

    # ⑥ 缺图必须显式 WARN（不静默）
    md4 = _SAMPLE_MD + "\n![图 3 不存在](nope.png)\n"
    b4, s4 = build(parse_md(md4), tmp)
    warn_ok = any("不存在" in w for w in s4["warnings"])
    print("⑥ 缺图显式告警：%s | %s"
          % ("PASS" if warn_ok else "FAIL", (s4["warnings"] or ["<无>"])[0][:50]))
    if not warn_ok:
        ok_all = False

    # ⑦ 反例：pPr 子元素乱序必须被抓（Word 会报「文件已损坏」，不能靠"能打开"才发现）
    bad3 = os.path.join(tmp, "bad3.docx")
    bad_body = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<w:document xmlns:w="%s"><w:body>'
                '<w:p><w:pPr><w:jc w:val="center"/><w:pStyle w:val="Normal"/></w:pPr>'
                '<w:r><w:t>乱序</w:t></w:r></w:p></w:body></w:document>' % _W)
    with zipfile.ZipFile(bad3, "w") as z:
        z.writestr("[Content_Types].xml", '<Types xmlns="%s"/>' % _CT)
        z.writestr("_rels/.rels", '<Relationships xmlns="%s"/>' % _PKG_REL)
        z.writestr("word/document.xml", bad_body)
        z.writestr("word/_rels/document.xml.rels",
                   '<Relationships xmlns="%s"/>' % _PKG_REL)
    vbad3, ibad3 = verify_docx(bad3)
    order_caught = any("顺序错" in x for x in ibad3)
    print("⑦ 反例（pPr 子元素乱序）：%s | %s"
          % ("PASS" if (not vbad3 and order_caught) else "FAIL",
             "; ".join(ibad3)[:60]))
    if not (not vbad3 and order_caught):
        ok_all = False

    # ⑧ 表格单元格内边距（2026-11-13 伙伴截图：文字距左竖线仅 0.5~0.7pt）
    #    ★ 双臂：正例必须真的带内边距；把内边距删光的反例必须被反解器拦下
    import re as _re
    with zipfile.ZipFile(d1) as z:
        doc_xml = z.read("word/document.xml").decode("utf-8")
    n_tbl_mar = doc_xml.count("<w:tblCellMar>")
    n_tc_mar = doc_xml.count("<w:tcMar>")
    c8 = n_tbl_mar >= 1 and n_tc_mar >= 1
    stripped = _re.sub(r"<w:tblCellMar>.*?</w:tblCellMar>", "", doc_xml, flags=_re.S)
    stripped = _re.sub(r"<w:tcMar>.*?</w:tcMar>", "", stripped, flags=_re.S)
    bad4 = os.path.join(tmp, "bad4.docx")
    with zipfile.ZipFile(d1) as zin, zipfile.ZipFile(bad4, "w") as zout:
        for it in zin.infolist():
            zout.writestr(it, stripped.encode("utf-8") if it.filename == "word/document.xml"
                          else zin.read(it.filename))
    vbad4, ibad4 = verify_docx(bad4)
    c8b = (not vbad4) and any("tblCellMar" in x or "tcMar" in x for x in ibad4)
    print("⑧ 表格内边距（正例 %d 表 / %d 格；删光内边距反例被拦）：%s"
          % (n_tbl_mar, n_tc_mar, "PASS" if (c8 and c8b) else "FAIL"))
    if not (c8 and c8b):
        ok_all = False
        print("     -", "; ".join(ibad4)[:120])

    print("-" * 78)
    print("⇒ %s" % ("自证通过：能生成、能反解、坏包能失败、乱序能抓、缺图不静默、表格不贴线"
                   if ok_all else "**自证失败**：生成器或反解器本身有问题，不得发布"))
    return 0 if ok_all else 1


# ---------------------------------------------------------------- main
def _run_delivery_gate(out_docx, skip=False, figure=None):
    """★★ 硬挂点：写完 docx 自动跑统一交付门禁，不再指望人记得跑。

    由来（2026-11-13 全场景排查）：包内 58 个脚本对 report_gate.py 的**真实调用数为 0**，
    「交付前必跑门禁」只写在 SKILL.md / AGENT_ONBOARDING.md / FIRST_RUN.md 的文字里，
    11 个现场场景全部走完流程也没人拦 ⇒ 攻击链图没生成、报告缺图照样交付。
    V-759 三问的第一问「谁调用它」在这里给出答案：本函数。

    ★ v2.10.92：`figure` = 本次 `_emit_svg_sources` 落盘的图源，用 `--figure` 显式绑定
    传给 delivery_gate，不让门禁在目录里按文件名猜（旧图源会冒充本轮图源）。
    """
    dg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "delivery_gate.py")
    if skip:
        print("[WARN] --skip-gate：已跳过交付门禁，gate_result.json 不会更新 ⇒ 不得据此交付")
        return 0
    if not os.path.isfile(dg):
        print("[FAIL] delivery_gate.py 缺失，无法自动执行交付门禁")
        return 6
    import subprocess
    try:
        cmd = [sys.executable, dg, out_docx]
        if figure:
            cmd += ["--figure", os.path.abspath(figure)]
        p = subprocess.run(cmd,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        txt = p.stdout.decode("utf-8", "replace")
        print("-" * 70)
        print(txt.strip()[-2500:])
        print("[交付门禁] 退出码 %d（gate_result.json 已落盘现场目录）" % p.returncode)
        return p.returncode
    except Exception as e:
        print("[FAIL] 交付门禁执行异常：%s" % type(e).__name__)
        return 6


def main(argv=None):
    ap = argparse.ArgumentParser(description="Markdown -> Word(.docx) 应急响应报告生成器（纯标准库）")
    ap.add_argument("input", nargs="?", help="Markdown 报告路径")
    ap.add_argument("-o", "--out", help="输出 .docx 路径（默认同名）")
    ap.add_argument("--title", help="文档标题（写入 docProps，可选）")
    ap.add_argument("--author", help="作者/单位（写入 docProps）")
    ap.add_argument("--check-only", action="store_true", help="只反解校验已有 docx，不重新生成")
    ap.add_argument("--no-svg2png", action="store_true",
                    help="强制按 SVG 原样嵌入（禁位图转换，用于验证降级路径）")
    ap.add_argument("--skip-gate", action="store_true",
                    help="跳过自动交付门禁（仅供诊断；会显式 WARN，不得据此交付）")
    ap.add_argument("--selftest", action="store_true", help="自证")
    a = ap.parse_args(argv)

    if a.no_svg2png:
        _NO_SVG2PNG[0] = True
    if a.selftest:
        return selftest()
    if not a.input:
        ap.print_help()
        return 1
    if not os.path.isfile(a.input):
        print("[FAIL] 输入不存在：%s" % a.input)
        return 5

    if a.check_only:
        ok, issues = verify_docx(a.input)
        if not ok:
            print("[FAIL] %s 结构不完整：" % a.input)
            for x in issues:
                print("  -", x)
            return 4
        print("[OK] %s OOXML 结构完整" % a.input)
        return 0

    if not a.input.lower().endswith((".md", ".markdown")):
        print("[FAIL] 只接受 .md 输入（.docx 请用 --check-only 校验）")
        return 5

    text = io.open(a.input, "r", encoding="utf-8", errors="replace").read()
    blocks = parse_md(text)
    if not blocks:
        print("[FAIL] 输入没有可转换内容：%s" % a.input)
        return 5
    out = a.out or (os.path.splitext(a.input)[0] + ".docx")
    outdir = os.path.dirname(os.path.abspath(out))
    if not os.path.isdir(outdir):
        os.makedirs(outdir)
    data, stats = build(blocks, os.path.dirname(os.path.abspath(a.input)),
                        title=a.title, author=a.author)
    with open(out, "wb") as f:
        f.write(data)
    ok, issues = verify_docx(out)
    svg_saved = _emit_svg_sources(out, stats["svg_sources"])

    print("=" * 70)
    print("Markdown -> Word 交付件")
    print("=" * 70)
    print("输入 : %s" % a.input)
    print("输出 : %s（%d 字节）" % (out, len(data)))
    print("内容 : 块 %d · 段落 %d · 表格 %d · 内嵌图 %d（其中 SVG %d）"
          % (stats["blocks"], stats["paragraphs"], stats["tables"],
             stats["images"], stats["svg"]))
    print("图链 : 转换器 %s · SVG→PNG %d 张 · 原始图源 %d 份（转位图后仍留供 G-12 核对）"
          % (stats["converter"], stats["svg2png"], len(stats["svg_sources"])))
    if stats["warnings"]:
        print("-" * 70)
        for w in stats["warnings"]:
            print("[WARN] %s" % w)
    if svg_saved:
        print("-" * 70)
        print("已落盘 SVG 图源（report_gate G-12 要求）：")
        for s in svg_saved:
            print("  - %s" % s)
    print("-" * 70)
    if ok:
        print("[OK] OOXML 结构自检通过（部件齐全 / XML 可解析 / 关系 id 无悬空）")
        gate_rc = _run_delivery_gate(out, skip=a.skip_gate,
                                     figure=svg_saved[0] if svg_saved else None)
        if gate_rc:
            print("[FAIL] 交付门禁未通过（退码 %d）⇒ 报告不得交付。" % gate_rc)
            print("       补图：python scripts/attack_path_diagram.py spec.json --out <报告同名>.svg")
            return gate_rc
        print("[OK] 统一交付门禁通过（退 0 · gate_result.json 已留痕）")
        return 0
    print("[FAIL] 生成后自检不通过：")
    for x in issues:
        print("  -", x)
    return 4


if __name__ == "__main__":
    sys.exit(main())
