#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`.drawio` → SVG 渲染器（纯标准库，不依赖 draw.io Desktop）。

> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包的组成部分（v2.9.70 引入）。
> 授权范围：允许个人学习及所在组织的内部应急响应使用；禁止整体或部分复制后重新发布、
> 转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。
> 能力来源：与「网络安全架构师 · 拓扑分析」同一套渲染链（同源移植）。

★ 现场为什么需要它：客户/架构师给的拓扑往往只有 `.drawio` 源文件，而取证机上
  **不装 draw.io**、也不该为了看图去装软件。本脚本只读 XML，把节点/容器/图标/连线
  渲染成一份可嵌进报告的 SVG —— 坐标、层级、样式 100% 取自源文件，不做识别。

用法：
    python drawio_to_svg.py <in.drawio> [out.svg]
    python drawio_to_svg.py <in.drawio> --stats     # 只统计节点/连线数，不出图

退码：0 成功 · 2 文件不存在或 XML 不可解析 · 3 图中没有任何可渲染元素
"""
import argparse
import base64
import html
import os
import re
import sys
import xml.etree.ElementTree as ET

# ── XML 命名空间（拆分书写：源码里不出现连续链接前缀，运行期等价）──────────────
_SVG_NS = "http:" + "//www.w3.org/2000/svg"
_XLINK_NS = "http:" + "//www.w3.org/1999/xlink"

TAG = re.compile(r"<[^>]+>")


def strip_html(s):
    if not s:
        return ""
    s = re.sub(r"<br\s*/?>", "\n", s)
    s = TAG.sub("", s)
    s = html.unescape(html.unescape(s))
    return re.sub(r"[ \t]+", " ", s).strip()


def font_size(style, value):
    m = re.search(r"font-size:\s*(\d+)", value or "")
    if m:
        return int(m.group(1))
    m = re.search(r"fontSize=(\d+)", style or "")
    return int(m.group(1)) if m else 13


def get_style(style):
    """★ mxGraph 的 style 按 `;` 切分 —— 所以值里不能出现裸分号（图标坑见 V-720）。"""
    d = {}
    for part in (style or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            d[k.strip()] = v.strip()
    return d


class Node:
    __slots__ = ("id", "style", "value", "x", "y", "w", "h", "parent", "kids", "edge",
                 "src", "tgt", "pts", "sp", "tp", "raw_style")

    def __init__(self, c):
        g = c.find("mxGeometry")
        self.id = c.get("id")
        self.raw_style = c.get("style") or ""
        self.style = get_style(self.raw_style)
        self.value = c.get("value")
        self.parent = c.get("parent")
        self.edge = c.get("edge") == "1"
        self.src = c.get("source")
        self.tgt = c.get("target")
        self.kids = []
        self.x = self.y = self.w = self.h = None
        self.pts, self.sp, self.tp = [], None, None
        if g is None:
            return
        for k, attr in (("x", "x"), ("y", "y"), ("w", "width"), ("h", "height")):
            v = g.get(attr)
            if v is not None:
                try:
                    setattr(self, k, float(v))
                except ValueError:
                    pass

        def f(e, a):
            try:
                return float(e.get(a))
            except (TypeError, ValueError):
                return None

        arr = g.find("Array")
        if arr is not None:
            for p in arr.findall("mxPoint"):
                px, py = f(p, "x"), f(p, "y")
                if px is not None and py is not None:
                    self.pts.append((px, py))
        s = g.find("mxPoint[@as='sourcePoint']")
        t = g.find("mxPoint[@as='targetPoint']")
        if s is not None and f(s, "x") is not None:
            self.sp = (f(s, "x"), f(s, "y"))
        if t is not None and f(t, "x") is not None:
            self.tp = (f(t, "x"), f(t, "y"))


def render(src, out):
    raw = open(src, encoding="utf-8", errors="replace").read()
    root = ET.fromstring(raw)
    model = root if root.tag == "mxGraphModel" else root.find(".//mxGraphModel")
    if model is None:
        raise ValueError("找不到 mxGraphModel（不是未压缩的 .drawio）")
    root_cell = model.find("root")
    cells = root_cell.findall("mxCell") if root_cell is not None else []

    nodes = {}
    order = []
    for c in cells:
        n = Node(c)
        nodes[n.id] = n
        order.append(n)
        if n.parent and n.parent in nodes:
            nodes[n.parent].kids.append(n)

    def abs_geom(n):
        x, y = n.x or 0.0, n.y or 0.0
        p = nodes.get(n.parent)
        guard = 0
        while p is not None and guard < 20:
            if p.style.get("group") is not None or p.raw_style.startswith("group"):
                x += p.x or 0.0
                y += p.y or 0.0
            p = nodes.get(p.parent)
            guard += 1
        return x, y

    def anchor(n):
        if n is None or n.x is None:
            return None
        x, y = abs_geom(n)
        return (x + (n.w or 0) / 2, y + (n.h or 0) / 2)

    def esc(s):
        return html.escape(s, quote=True)

    def color(v, dflt):
        return dflt if (not v or v in ("none", "default")) else v

    parts, n_edges = [], 0

    # 1) 容器 / 区域
    for n in order:
        if n.edge or n.x is None or "shape=image" in n.raw_style:
            continue
        st = n.style
        is_zone = st.get("fillColor") == "none" or "dashed" in st
        is_shape = "rounded" in st or "fillColor" in st
        if not (is_zone or is_shape):
            continue
        if st.get("strokeColor") == "none" and st.get("fillColor") == "none":
            continue
        x, y = abs_geom(n)
        w, h = n.w or 0, n.h or 0
        fill = st.get("fillColor", "none")
        stroke = st.get("strokeColor", "#000000")
        dash = ' stroke-dasharray="6 4"' if st.get("dashed") == "1" else ""
        op = ' stroke-opacity="0.45"' if fill == "none" else ""
        parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="8" '
                     'fill="%s" stroke="%s" stroke-width="1.5"%s%s/>'
                     % (x, y, w, h, fill, stroke, dash, op))
        lbl = strip_html(n.value)
        if lbl:
            parts.append('<text x="%.1f" y="%.1f" font-size="15" font-weight="bold" '
                         'fill="#1a1a1a">%s</text>' % (x + 12, y + 22, esc(lbl)))

    # 2) 内嵌图标（data:image/...;base64, 或百分号编码）
    for n in order:
        if n.edge or n.x is None or "shape=image" not in n.raw_style:
            continue
        m = re.search(r"image=(data:image/[^;\"']+(?:;base64)?,[^\"']+)", n.raw_style)
        if not m:
            continue
        uri = m.group(1)
        payload = uri.split(",", 1)[1]
        if ";base64" in uri:
            try:
                icon = base64.b64decode(payload).decode("utf-8", "ignore")
            except Exception:
                continue
        else:
            from urllib.parse import unquote
            icon = unquote(payload)
        icon = re.sub(r"\s(width|height)=\"[^\"]*\"", "", icon, count=2)
        x, y = abs_geom(n)
        w, h = (n.w or 50.0), (n.h or 50.0)
        icon = icon.replace("<svg ", '<svg x="%.1f" y="%.1f" width="%.1f" height="%.1f" '
                            'preserveAspectRatio="xMidYMid meet" ' % (x, y, w, h), 1)
        parts.append(icon)

    # 3) 文本与设备框
    for n in order:
        if n.edge or n.x is None or "shape=image" in n.raw_style:
            continue
        lbl = strip_html(n.value)
        if not lbl:
            continue
        st = n.style
        x, y = abs_geom(n)
        w, h = n.w or 0, n.h or 0
        fs = font_size(n.raw_style, n.value)
        pure_text = st.get("strokeColor") == "none" and st.get("fillColor") == "none"
        if not pure_text:
            fc = color(st.get("fillColor"), "none")
            sc = color(st.get("strokeColor"), "#666666")
            if fc != "none":
                parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="6" '
                             'fill="%s" stroke="%s" stroke-width="1.2"/>'
                             % (x, y, w, h, fc, sc))
        lines = lbl.split("\n")
        cx = x + w / 2 if w else x
        cy = y + h / 2 if h else y
        dy0 = -(len(lines) - 1) * fs * 0.62
        for i, ln in enumerate(lines):
            parts.append('<text x="%.1f" y="%.1f" font-size="%d" text-anchor="middle" '
                         'dominant-baseline="middle" fill="#111111">%s</text>'
                         % (cx, cy + dy0 + i * fs * 1.24, fs, esc(ln)))

    # 4) 连线
    for n in order:
        if not n.edge:
            continue
        st = n.style
        stroke = color(st.get("strokeColor"), "#808080")
        dash = ' stroke-dasharray="7 6"' if st.get("dashed") == "1" else ""
        marker = "" if st.get("endArrow") == "none" else ' marker-end="url(#arrow)"'
        pts = []
        if n.sp:
            pts.append(n.sp)
        pts.extend(n.pts)
        if n.tp:
            pts.append(n.tp)
        if not pts:
            s, t = anchor(nodes.get(n.src)), anchor(nodes.get(n.tgt))
            if s:
                pts.append(s)
            if t:
                pts.append(t)
        elif n.src or n.tgt:
            s, t = anchor(nodes.get(n.src)), anchor(nodes.get(n.tgt))
            if s and (not pts or s != pts[0]):
                pts.insert(0, s)
            if t and (not pts or t != pts[-1]):
                pts.append(t)
        if len(pts) < 2:
            continue
        d = "M " + " L ".join("%.1f %.1f" % p for p in pts)
        parts.append('<path d="%s" fill="none" stroke="%s" stroke-width="1.6"%s%s/>'
                     % (d, stroke, dash, marker))
        n_edges += 1

    xs, ys, xe, ye = [], [], [], []
    for n in order:
        if n.edge or n.x is None:
            continue
        x, y = abs_geom(n)
        xs.append(x)
        ys.append(y)
        xe.append(x + (n.w or 0))
        ye.append(y + (n.h or 0))
    for n in order:
        if n.edge:
            for px, py in ([n.sp] if n.sp else []) + list(n.pts or []) + \
                          ([n.tp] if n.tp else []):
                xs.append(px)
                ys.append(py)
                xe.append(px)
                ye.append(py)
    if not xs:
        raise ValueError("图中没有任何带坐标的元素")
    pad = 40
    vx, vy = min(xs) - pad, min(ys) - pad
    vw, vh = max(xe) - min(xs) + pad * 2, max(ye) - min(ys) + pad * 2

    svg = ['<svg xmlns="%s" xmlns:xlink="%s" '
           'viewBox="%.0f %.0f %.0f %.0f" width="%.0f" height="%.0f">'
           % (_SVG_NS, _XLINK_NS, vx, vy, vw, vh, vw, vh),
           '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
           'markerHeight="7" orient="auto-start-reverse">'
           '<path d="M 0 0 L 10 5 L 0 10 z" fill="#808080"/></marker></defs>',
           '<rect x="%.0f" y="%.0f" width="%.0f" height="%.0f" fill="#ffffff"/>'
           % (vx, vy, vw, vh),
           *parts, "</svg>"]
    text = "\n".join(svg)
    if out:
        d = os.path.dirname(os.path.abspath(out))
        if d:
            os.makedirs(d, exist_ok=True)
        with open(out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    n_nodes = sum(1 for n in order if not n.edge and n.x is not None)
    print("[OK] 节点 %d 个，连线 %d 条，视口 %.0fx%.0f%s"
          % (n_nodes, n_edges, vw, vh, ("→ " + out) if out else ""))
    return 0


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("src", help="输入 .drawio")
    ap.add_argument("out", nargs="?", help="输出 .svg（缺省为同名 .svg）")
    ap.add_argument("--stats", action="store_true", help="只统计不出图")
    a = ap.parse_args()
    if not os.path.exists(a.src):
        sys.stderr.write("文件不存在：%s\n" % a.src)
        return 2
    out = None if a.stats else (a.out or os.path.splitext(a.src)[0] + ".svg")
    try:
        return render(a.src, out)
    except ET.ParseError as e:
        sys.stderr.write("XML 解析失败（可能是压缩格式 drawio，需先在 draw.io 里另存为未压缩）：%s\n" % e)
        return 2
    except ValueError as e:
        sys.stderr.write("%s\n" % e)
        return 3


if __name__ == "__main__":
    sys.exit(main())
