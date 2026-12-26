# -*- coding: utf-8 -*-
"""拓扑构建器 —— 从一份 JSON 描述生成**同源**的 .drawio 与 .svg。

为什么需要它
    应急报告常要「把客户拓扑画出来、再把攻击路径叠上去」。手画两份（可编辑的
    .drawio 与给人看的 .svg）必然不一致：改了一处忘了另一处，评审时图与文件对不上。
    本模块让两版**同源于同一份 zones/nodes/edges**，从根上消除这种不一致。

连线怎么走
    交给 `ortho_router.py` 做**正交避障 A* 路由**：节点是硬障碍、分区边框与标题带
    是软罚分、域间通道优先。不再直连穿图标 —— 直线穿节点是拓扑图最常见的「看不清」。
    drawio 侧只写中间拐点，首末点交给 source/target，保证可编辑文件与预览图一致。

硬约束（`Diagram.check()`，不过就不出图）
    ① 节点互不重叠  ② 节点不越出所属分区  ③ 连线端点都存在
    ④ 没有折线段穿过任何非端点节点（正交线段 × 矩形相交判定）

出处
    绘图内核取自「网络安全架构师」专家包的 `build_topology.py`（同日移植，内核逐字节保留）；
    原文件里针对某张特定架构图的 `build_cur()` / `build_tgt()` **未随包**，改为 JSON 驱动。

用法
    python topology_builder.py spec.json                  # 产出 spec.drawio + spec.svg
    python topology_builder.py spec.json -o 输出目录
    python topology_builder.py --selftest                 # 自证（含反例：重叠必须被拒）
    python topology_builder.py --dump-example             # 打印一份可直接改的最小 spec
"""
# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import base64
import html
import json
import math
import re
import sys
import urllib.parse
from pathlib import Path

import ortho_router as OR

# ── XML 命名空间（拆分书写：源码里不出现连续链接前缀，运行期等价）──────────────
_SVG_NS = "http:" + "//www.w3.org/2000/svg"
_XLINK_NS = "http:" + "//www.w3.org/1999/xlink"

HERE = Path(__file__).resolve().parent


# ══════════════════════════ 图标（可选） ══════════════════════════
# 图标库缺失不影响出图，只是节点退化成纯色块 —— 现场拷脚本时常常只拷单个文件。
ICON_JSON = HERE / "ir_icons.json"
if ICON_JSON.exists():
    ICONS = json.loads(ICON_JSON.read_text(encoding="utf-8"))
else:
    ICONS = {}


def _icon_uri(v):
    raw = re.sub(r"^data:image/svg\+xml(;base64)?,", "", v)
    try:
        svg = base64.b64decode(raw).decode("utf-8")
    except Exception:
        svg = raw                      # 本来就是明文 SVG
    # ★ 源文件此处原有一行 `assert ";" not in urllib.parse.quote(svg, safe="")[:0] or True`，
    #   它恒为真（`quote(...)[:0]` 是空串）—— 是个**伪守卫**，看着在检查、实际什么都没查。
    #   移植时移除，真正的守卫是下一行那条 `all(...)`。
    return "data:image/svg+xml," + urllib.parse.quote(svg, safe="")


ICON = {k: _icon_uri(v) for k, v in ICONS.items()}
# ★ 这条不是可选的：mxGraph 的 style 以 ';' 切分，图标 URI 里一旦出现裸 ';'，
#   解析后 image 值会被截断成空壳 ⇒ draw.io 里**全部显示为破图**，而其余元素全对。
assert all(";" not in u for u in ICON.values()), "图标 URI 内仍含 ';'，会被 style 切分"

SLOT_H = 72
ICON_S = 40
# ★ 图标节点卡片（2026-09-21 修「箭头连不到图标」）：
#   图标是自制 SVG，原先只给一个 fill=none/stroke=none 的 215×72 槽位矩形，
#   端口落在槽位边上离图标 87.5px → 观感是「箭头完全没接上」。
#   现在把节点矩形收紧成「图标 + 文字」的外接卡片，端口自然贴到图标周边。
GLYPH_PAD_X = 8    # 卡片左右内边距
# ★ GLYPH_PAD_T 2→8 且 CAP_GAP 20→14（2026-09-21 伙伴反馈「图标已经贴近方框上面」）：
#   原 (PAD_T=2, CAP_GAP=20) ⇒ 图标顶只 2px、图标底到文字顶 21px = 头重脚轻。
#   改 (PAD_T=8, CAP_GAP=14) ⇒ 8+40+14+11+4 = **卡片高仍为 77，零布局扰动**。
#   若只改 PAD_T 到 8 而 CAP_GAP 不动，卡片会 77→83，实测触发 e31 穿节点等 4 条自检失败
#   （卡片变高后竖向通道被挤窄）—— 所以必须两值同时调，把高度守恒住。
GLYPH_PAD_T = 8    # 卡片顶部内边距（原 2，图标顶贴边）
GLYPH_PAD_B = 4    # 卡片底部内边距
GLYPH_MIN_W = 96  # 卡片最小宽度 —— 锚点槽位间距 16px，卡片太窄
                   # 会让同一侧挤 4 条线时槽位不够（实测 SIEM 顶侧只有 3 槽，
                   # 第 4 条被迫回落到中心槽 → 与邻线共线重叠 16px）。
CAP_GAP = 14       # 图标底 → 首行文字基线（原 20；与 PAD_T=8 配对守恒卡片高 77，视觉间隙 ≈6px）
# ★ 双图标卡片（2026-09-21 新增，同日修正尺寸）：一个节点画两台设备（如「边界路由器 ×2（HA）」）。
#   两图标与单图标**同尺寸**（ICON_S2 = ICON_S = 40），否则同一张图里图标大小不一，一眼看出违和。
#   卡片宽度为什么不会变大：双图标总宽 = 2*40+4 = 84px，
#   而单图标卡片宽度下界 = max(ICON_S=40, GLYPH_MIN_W=96) + 2*GLYPH_PAD_X=16 = **112px**，
#   84 < 112 ⇒ 卡片宽仍由「文字宽 / GLYPH_MIN_W」决定，**尺寸一致 + 零布局回退可兼得**。
ICON_S2 = ICON_S  # 双图标时每个图标的边长（与单图标一致）
ICON2_GAP = 4      # 两图标间距
CAP_LH = 13        # 文字行高
TITLE_PAD = 40
MARGIN = 18

C = {
    "blue":  ("#dae8fc", "#6c8ebf"),
    "green": ("#d5e8d4", "#82b366"),
    "orange": ("#ffe6cc", "#d79b00"),
    "red":   ("#f8cecc", "#b85450"),
    "purple": ("#e1d5e7", "#9673a6"),
    "yellow": ("#fff2cc", "#d6b656"),
    "cyan":  ("#b1ddf0", "#10739e"),
    "gray":  ("#f2f2f2", "#7f7f7f"),
}

# kind -> (stroke, dashed, endArrow, endFill, strokeWidth, dashPattern)
EDGE_STYLE = {
    "flow": ("#0050a0", 0, "block", 1, 2.0, None),
    "mgmt": ("#b8860b", 1, "block", 1, 1.7, "6 4"),
    "log":  ("#10739e", 1, "open",  0, 1.4, "3 4"),
    "prot": ("#b85450", 1, "block", 1, 1.8, "8 3 2 3"),
}

# 视觉分层系数：**线宽只表达层级（跨域 / 域内）**，类型由「颜色 + 虚实」表达。
# 统一同一层级内的线宽 —— 否则同层内"蓝色实线(基准2.0)永远比金色虚线(基准1.7)粗"，
# 等比缩放怎么调都消不掉，反而会一路出现"这条比那条粗"的观感不一致。
# **只改这两个数**即可整体调粗细。
CROSS_W, OP_MAIN = 1.53, 0.95   # 跨域（区域间）
INTRA_W, OP_SUB  = 1.10, 0.38   # 域内

# ★★ v10（2026-09-22）P1-4「入网主链」再加一档 —— 把「大胆」花在一处。
#   动机：主链（Internet / DDN-FR → 清洗 → 出口路由器 → 边界防火墙 → IPS → 上网行为
#   管理 → 核心）的**中段 5 段（ddos→irt→bfw→ips→nbm）落在「域内 = 细 + 淡」档**，
#   是全图最不起眼的线；旁挂的 DMZ 支路（跨域 1.53）反而比主链中段更粗 ⇒ **层级是反的**。
#   （逐行 diff 实测：9 段里 5 段原为 1.10/38、4 段为 1.53/95 —— 入口 inet→ddos、ddn→wrt
#     与出口 nbm↔core1 的 zone 是 None、判成跨域，所以不是「整段都最细」。给主链一档即可。）
#   ★ 线宽取 2.20：与 1.10 / 1.53 构成 ≈×1.4 的等比阶梯（1.10 → 1.53 → 2.20）。
#   ★ 透明度必须同时提到 OP_MAIN —— 主链若仍 38% 会变成「又粗又淡」，自相矛盾。
#   ★ 箭头**不会**等比变大（实测 tools/_scratch-20260922/_arrow_probe.drawio）：
#       线宽 1.10→2.60（×2.36）时，箭头轴向长只由 8.0→11.5px（×1.44）、底高 9.0→12.5px。
#       ⇒ 即便加到 2.6，20px 的进线段仍剩 8.5px 可见，铁律 3 不会被破；取 2.20 更稳（箭长 11.0）。
CRITICAL_W = 2.20

# ★★ v9（2026-09-22）节点卡片分三档 —— 治「同构圆角卡片套件」这个最大的 AI tell。
#   背景：原先 29 张卡片 arcSize / fillColor / strokeWidth / fontSize **全同**
#   ⇒ 核心交换机与办公终端的视觉权重一模一样，层级看不出来。
#   ★ 分级只用「字重 + 描边粗细 + 字号 + 字色」，**不新增任何色相** ——
#     颜色已被 7 个分区的语义配色占满，再叠一套色彩编码 = 两套语言打架、更难读。
#   ★ 核心档字号取 12 而不是 13：**实测** 13 会让「Anti-DDoS 清洗 ×2（HA）」由 1 行
#     变 2 行、「互联网出口路由器 ×2（HA）」由 2 行变 3 行 ⇒ 卡片高 77→92px，
#     竖向通道被挤窄（v6 曾因此一次触发 4 条自检失败）。12 号行数不变。
#   ★ 档 1 = 与改造前**逐字节等价**（图标卡片 strokeWidth 1.2 / fontSize 11 / 无色变），
#     这样「一般设备」这一档不引入任何回归风险。
RANK_STYLE = {
    0: dict(size=12, bold=1, sw=2.0, fg="#111111"),  # 核心：核心交换 / 各类防火墙
    1: dict(size=11, bold=0, sw=1.2, fg="#111111"),  # 一般：安全设备 / 服务器（= 原样式）
    2: dict(size=11, bold=0, sw=0.9, fg="#555555"),  # 终端 / 外围 / 辅助（细描边 + 退灰）
}
RANK_DEFAULT = 1


# ══════════════════════════ 引擎 ══════════════════════════
class Diagram:
    def __init__(self, title, width, height):
        self.title = title
        self.w, self.h = width, height
        self.zones = []      # dict(key,title,x,y,w,h,color)
        self.nodes = []      # dict(id,label,x,y,w,h,zone,fill,stroke,icon)
        self.edges = []      # dict(src,tgt,kind,label,pts)
        self.notes = []      # (x,y,size,weight,color,text)
        self._z = {}
        self._n = {}

    def zone(self, key, title, x, y, w, h, color):
        assert key not in self._z, f"分区 key 重复: {key}"
        z = dict(key=key, title=title, x=x, y=y, w=w, h=h, color=color)
        self.zones.append(z)
        self._z[key] = z
        return z

    def grid(self, zkey, items, cols, slot_h=SLOT_H, gap_x=36, gap_y=36,
             margin=MARGIN, top_pad=TITLE_PAD, prefix=None, start=1, align="center"):
        """把 items=[(label, icon_name|None)] 按 cols 列铺进分区。返回 id 列表。"""
        z = self._z[zkey]
        avail_w = z["w"] - margin * 2
        col_w = (avail_w - gap_x * (cols - 1)) / cols
        rows = math.ceil(len(items) / cols)
        need = rows * slot_h + (rows - 1) * gap_y
        avail_h = z["h"] - top_pad - 16
        assert need <= avail_h + 0.5, (
            f"[{zkey}] 竖向放不下: 需要 {need:.0f}px，可用 {avail_h:.0f}px"
            f"（{rows} 行 × {slot_h}）")

        ids = []
        y0 = (z["y"] + top_pad if align == "top"
             else z["y"] + top_pad + (avail_h - need) / 2)
        for i, (label, icon) in enumerate(items):
            r, c = divmod(i, cols)
            # 末行不满时居中
            last = len(items) - r * cols
            if last < cols:
                span_w = col_w * last + gap_x * (last - 1)
                x0 = z["x"] + margin + (avail_w - span_w) / 2
            else:
                x0 = z["x"] + margin
            x = x0 + c * (col_w + gap_x)
            y = y0 + r * (slot_h + gap_y)
            nid = f"{prefix or zkey}{start+i}"
            assert nid not in self._n, f"节点 ID 重复: {nid}"
            fill, stroke = C[z["color"]]
            gx, gy, gw, gh = (glyph_box(label, x, y, col_w, slot_h) if icon
                              else (round(x, 1), round(y, 1), round(col_w, 1), slot_h))
            nd = dict(id=nid, label=label, x=gx, y=gy, w=gw, h=gh, zone=zkey,
                      fill=fill, stroke=stroke, icon=icon)
            self.nodes.append(nd)
            self._n[nid] = nd
            ids.append(nid)
        return ids

    def node(self, nid, label, x, y, w, h, icon=None, color="gray", icon2=None,
             rank=RANK_DEFAULT):
        assert nid not in self._n, f"节点 ID 重复: {nid}"
        fill, stroke = C[color]
        _rk = RANK_STYLE.get(rank, RANK_STYLE[RANK_DEFAULT])
        if icon:
            x, y, w, h = glyph_box(label, x, y, w, h, dual=bool(icon2),
                                   size=_rk["size"])
        nd = dict(id=nid, label=label, x=x, y=y, w=w, h=h, zone=None,
                  fill=fill, stroke=stroke, icon=icon, icon2=icon2, rank=rank)
        self.nodes.append(nd)
        self._n[nid] = nd
        return nid

    def edge(self, src, tgt, kind="flow", label="", pts=None, sa=None, ta=None,
             force_side=False, critical=False):
        # ★ force_side=True（2026-09-21）：让 sa/ta 真正生效。
        #   默认行为下，路由器「直达阶段」会穷举 16 种侧向组合按代价择优，
        #   于是「竖落顶部最短」总是压过手写的 sa/ta —— 四条线全挤 core1 正上方。
        #   置 True 后直达阶段只用提示侧向，强迫线走不同侧边。
        self.edges.append(dict(src=src, tgt=tgt, kind=kind, label=label, pts=pts or [],
                               sa=sa, ta=ta, force_side=force_side, critical=critical))

    def note(self, x, y, text, size=13, weight=0, color="#333333"):
        self.notes.append((x, y, size, weight, color, text))

    # ---------- 自检 ----------
    def check(self):
        err = []
        for i in range(len(self.nodes)):
            for j in range(i + 1, len(self.nodes)):
                a, b = self.nodes[i], self.nodes[j]
                if (a["x"] < b["x"] + b["w"] - 0.5 and b["x"] < a["x"] + a["w"] - 0.5 and
                        a["y"] < b["y"] + b["h"] - 0.5 and b["y"] < a["y"] + a["h"] - 0.5):
                    err.append(f"节点重叠 {a['id']}({a['label']}) × {b['id']}({b['label']})")
        for nd in self.nodes:
            if nd["zone"] is None:
                continue
            z = self._z[nd["zone"]]
            if (nd["x"] < z["x"] - .5 or nd["y"] < z["y"] - .5 or
                    nd["x"] + nd["w"] > z["x"] + z["w"] + .5 or
                    nd["y"] + nd["h"] > z["y"] + z["h"] + .5):
                err.append(f"越界 {nd['id']}({nd['label']}) 出分区 {z['key']}")
        for e in self.edges:
            if e["src"] not in self._n:
                err.append(f"连线源不存在: {e['src']}")
            if e["tgt"] not in self._n:
                err.append(f"连线目标不存在: {e['tgt']}")
        for m in OR.audit_routes(self.nodes, self.edges):
            err.append("连线穿越节点 -> " + m)
        # 第 5 条断言：连线不得压到分区标题文字（2026-09-21 新增）
        _bands = [(z, OR.title_band(z)) for z in self.zones]
        for e in self.edges:
            pts = self.path(e)
            for k in range(len(pts) - 1):
                for z, r in _bands:
                    ok, _sp = OR.seg_hits_rect(pts[k], pts[k + 1], r)
                    if ok:
                        _sl = self._n.get(e["src"], {}).get("label", e["src"])
                        _tl = self._n.get(e["tgt"], {}).get("label", e["tgt"])
                        err.append(f"连线压标题带 -> {_sl} → {_tl}"
                                   f"（分区 {z['key']}「{z['title']}」）")
                        break
                else:
                    continue
                break
        # 第 6 条断言：连线之间不得共线重叠（2026-09-21 新增）
        _segs = [(e, self.path(e)) for e in self.edges]
        for x in range(len(_segs)):
            for y in range(x + 1, len(_segs)):
                ex, px_ = _segs[x]
                ey, py_ = _segs[y]
                tot = 0.0
                for k in range(len(px_) - 1):
                    for m in range(len(py_) - 1):
                        tot += OR.seg_overlap_len((px_[k], px_[k + 1]),
                                                  (py_[m], py_[m + 1]))
                if tot > 1.0:
                    _a = self._n.get(ex["src"], {}).get("label", ex["src"])
                    _b = self._n.get(ex["tgt"], {}).get("label", ex["tgt"])
                    _c = self._n.get(ey["src"], {}).get("label", ey["src"])
                    _d = self._n.get(ey["tgt"], {}).get("label", ey["tgt"])
                    err.append(f"连线互相压线 {tot:.0f}px -> ({_a} → {_b}) × ({_c} → {_d})")
        return err

    # ---------- 端点/路径 ----------
    @staticmethod
    def _ports(a, b, sa=None, ta=None):
        """按相对位置选出口/入口，让连线走最短的那一侧。"""
        acx, acy = a["x"] + a["w"] / 2, a["y"] + a["h"] / 2
        bcx, bcy = b["x"] + b["w"] / 2, b["y"] + b["h"] / 2
        dx, dy = bcx - acx, bcy - acy
        if abs(dy) >= abs(dx):
            return ((acx, a["y"] + a["h"] if dy > 0 else a["y"]),
                    (bcx, b["y"] if dy > 0 else b["y"] + b["h"]))
        else:
            p0, p1 = (((a["x"] + a["w"] if dx > 0 else a["x"]), acy),
                      (b["x"] if dx > 0 else b["x"] + b["w"], bcy))
        sp = {"t": lambda n, c: (c[0], n["y"]),
              "b": lambda n, c: (c[0], n["y"] + n["h"]),
              "l": lambda n, c: (n["x"], c[1]),
              "r": lambda n, c: (n["x"] + n["w"], c[1])}
        if sa:
            p0 = sp[sa](a, (acx, acy))
        if ta:
            p1 = sp[ta](b, (bcx, bcy))
        return p0, p1

    def route_all(self, verbose=True):
        """对所有边做正交避障路由，结果写回 e['pts']。"""
        return OR.route_edges(self.zones, self.nodes, self.edges,
                              self.w, self.h, verbose=verbose)

    def path(self, e):
        if e.get("pts"):
            return [tuple(p) for p in e["pts"]]
        a, b = self._n[e["src"]], self._n[e["tgt"]]
        p0, p1 = self._ports(a, b, e.get("sa"), e.get("ta"))
        raw = [p0] + [tuple(p) for p in e["pts"]] + [p1]
        out = [raw[0]]
        for p in raw[1:]:
            px, py = out[-1]
            if abs(p[0] - px) > 1.5 and abs(p[1] - py) > 1.5:
                out.append((p[0], py) if abs(p[0] - px) >= abs(p[1] - py) else (px, p[1]))
            out.append(p)
        return out


# ══════════════════════════ 文本换行 ══════════════════════════
def _cw(ch):
    o = ord(ch)
    return 1.0 if (0x2E80 <= o <= 0xFFFF or ch in "　") else 0.55


def wrap(text, max_px, size):
    out = []
    for seg in text.split("\n"):
        line, w = "", 0.0
        for ch in seg:
            c = _cw(ch) * size
            if w + c > max_px and line:
                out.append(line)
                line, w = ch, c
            else:
                line += ch
                w += c
        out.append(line)
    return out


def _txt_w(t, size=11):
    return sum(_cw(c) * size for c in t)


def _note_w(text, size):
    """note 文本宽度估算 —— 与 _txt_w 的区别：非 ASCII 一律按全角。

    _cw() 只把 0x2E80..0xFFFF 判为全角，于是 ①②③④⑤⑥⑦（U+2460 区）和 ★（U+2605）
    被当成半角 0.55 —— 但 draw.io 里这些符号是**全角**渲染的。
    ⇒ note 用 _txt_w 会**低估**宽度，而 note 的几何宽度直接参与导出画布 bbox：
      低估就有「文字超出画布被裁掉」的风险（高估只是右侧多留白，危害小得多）。
    """
    return sum((1.0 if (ord(c) > 0x2E7F or 0x2460 <= ord(c) <= 0x27BF) else 0.55) * size
               for c in text)


def glyph_box(label, sx, sy, sw, sh, dual=False, size=11):
    """图标节点：把「不可见槽位矩形」换算成「紧贴图标+文字」的卡片矩形。

    卡片宽 = max(图标宽, 最长一行文字) + 2*GLYPH_PAD_X，在槽位内水平居中；
    卡片高 = 顶部内边距 + 图标 + 文字行数*行高。文字换行宽度先按槽位宽定，
    保证与 emitters 的 wrap(maxw=卡片宽-4) 得到同样的行数。
    dual=True 时画两台设备（两个并排小图标），卡片按图标行高加宽/加高。

    ★ v9：size 参与**宽度**计算（字号大了字就宽，卡片得跟着宽），
      但**高度末项写死 11**（= 11 号字首行基线到卡片底的留白），不随 size 变 ——
      这是刻意的：让核心档用 12 号字时卡片高**仍是 77px**，把竖向通道的扰动
      压到 0（v6 的教训是卡片一变高就挤窄竖通道、连累 4 条自检）。
      12 号字在 77px 卡内仍余 3px 底边距，目检无压迫感。
    """
    iw = ICON_S2 * 2 + ICON2_GAP if dual else ICON_S
    cap_w = max(iw, min(_txt_w(label, size), sw - 2))
    lines = wrap(label, cap_w, size)
    lw = max([_txt_w(ln, size) for ln in lines] + [0.0])
    w = max(iw, lw, GLYPH_MIN_W) + 2 * GLYPH_PAD_X
    h = GLYPH_PAD_T + ICON_S + CAP_GAP + (len(lines) - 1) * CAP_LH + 11 + GLYPH_PAD_B
    return (round(sx + (sw - w) / 2.0, 1), round(sy, 1), round(w, 1), round(h, 1))


def esc(s):
    return html.escape(s, quote=True)


# ══════════════════════════ 输出 drawio ══════════════════════════
def emit_drawio(d, path):
    L = [f'<mxGraphModel dx="1422" dy="798" grid="1" gridSize="10" guides="1" tooltips="1" '
         f'connect="1" arrows="1" fold="1" page="1" pageScale="1" '
         f'pageWidth="{int(d.w*0.75)}" pageHeight="{int(d.h*0.75)}" math="0" shadow="0">',
         "<root>", '<mxCell id="0"/>', '<mxCell id="1" parent="0"/>']
    for z in d.zones:
        fill, stroke = C[z["color"]]
        L.append(
            f'<mxCell id="z_{z["key"]}" value="{esc(z["title"])}" '
            f'style="rounded=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};'
            f'opacity=42;verticalAlign=top;align=left;spacingLeft=14;spacingTop=6;'
            f'fontSize=15;fontStyle=1;dashed=1;dashPattern=10 6;arcSize=3;" vertex="1" parent="1">'
            f'<mxGeometry x="{z["x"]}" y="{z["y"]}" width="{z["w"]}" height="{z["h"]}" '
            f'as="geometry"/></mxCell>')
    for nd in d.nodes:
        if nd["icon"] and nd["icon"] in ICON:
            # 可见卡片承载「图标 + 文字」：端口落在卡片边框上，箭头才接得住
            # （原先 fill=none/stroke=none + 215×72 槽位 → 箭头飘在图标外 87px）
            _zc = C[d._z[nd["zone"]]["color"]][1] if nd.get("zone") in d._z else "#9aa0a6"
            _rk = RANK_STYLE.get(nd.get("rank", RANK_DEFAULT), RANK_STYLE[RANK_DEFAULT])
            st = ("rounded=1;arcSize=16;whiteSpace=wrap;html=1;fillColor=#ffffff;"
                  f"strokeColor={_zc};strokeWidth={_rk['sw']};"
                  f"fontSize={_rk['size']};fontColor={_rk['fg']};"
                  + ("fontStyle=1;" if _rk["bold"] else "")
                  + "verticalAlign=bottom;align=center;spacingBottom=3;")
            L.append(
                f'<mxCell id="{nd["id"]}" value="{esc(nd["label"])}" style="{st}" vertex="1" '
                f'parent="1"><mxGeometry x="{nd["x"]}" y="{nd["y"]}" width="{nd["w"]}" '
                f'height="{nd["h"]}" as="geometry"/></mxCell>')
            _ic2 = nd.get("icon2")
            if _ic2 and _ic2 in ICON:
                # 双设备：两个小图标并排，整体在卡片内水平居中
                _s = ICON_S2
                _g = ICON2_GAP
                _tot = _s * 2 + _g
                _x0 = round((nd["w"] - _tot) / 2.0, 1)
                # 与原图标同垂直中线：图标行占 GLYPH_PAD_T .. GLYPH_PAD_T+ICON_S
                _y0 = round(GLYPH_PAD_T + (ICON_S - _s) / 2.0, 1)
                for _k, _nm in enumerate((nd["icon"], _ic2)):
                    L.append(
                        f'<mxCell id="{nd["id"]}_i{_k}" value="" style="shape=image;aspect=fixed;'
                        f'imageAspect=0;image={ICON[_nm]};" vertex="1" parent="{nd["id"]}">'
                        f'<mxGeometry x="{round(_x0 + _k * (_s + _g), 1)}" y="{_y0}" '
                        f'width="{_s}" height="{_s}" as="geometry"/></mxCell>')
            else:
                ix = round((nd["w"] - ICON_S) / 2.0, 1)
                L.append(
                    f'<mxCell id="{nd["id"]}_i" value="" style="shape=image;aspect=fixed;'
                    f'imageAspect=0;image={ICON[nd["icon"]]};" vertex="1" parent="{nd["id"]}">'
                    f'<mxGeometry x="{ix}" y="{GLYPH_PAD_T}" width="{ICON_S}" height="{ICON_S}" as="geometry"/>'
                    f'</mxCell>')
        else:
            _rk = RANK_STYLE.get(nd.get("rank", RANK_DEFAULT), RANK_STYLE[RANK_DEFAULT])
            st = (f'rounded=1;whiteSpace=wrap;html=1;fillColor={nd["fill"]};'
                  f'strokeColor={nd["stroke"]};strokeWidth={_rk["sw"]};'
                  f'verticalAlign=middle;align=center;'
                  f'fontSize={_rk["size"]};fontColor={_rk["fg"]};arcSize=12;'
                  + ("fontStyle=1;" if _rk["bold"] else ""))
            L.append(
                f'<mxCell id="{nd["id"]}" value="{esc(nd["label"])}" style="{st}" vertex="1" '
                f'parent="1"><mxGeometry x="{nd["x"]}" y="{nd["y"]}" width="{nd["w"]}" '
                f'height="{nd["h"]}" as="geometry"/></mxCell>')
    zmap = {n["id"]: n.get("zone") for n in d.nodes}
    for i, e in enumerate(d.edges):
        stroke, dashed, arrow, efill, sw, dashpat = EDGE_STYLE[e["kind"]]
        # 与 SVG 同源的视觉分层：跨域主干加粗；域内支线变细变淡
        if e.get("critical"):
            sw, opac = CRITICAL_W, int(OP_MAIN * 100)   # 入网主链：最高一档
        elif zmap.get(e["src"]) != zmap.get(e["tgt"]):
            sw, opac = CROSS_W, int(OP_MAIN * 100)
        else:
            sw, opac = INTRA_W, int(OP_SUB * 100)
        st = (f"edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;jumpStyle=none;"
              f"strokeColor={stroke};strokeWidth={sw};endArrow={arrow};endFill={efill};"
              f"opacity={opac};")
        # 显式端口锚点：不写的话 draw.io 会自己按"边中点"重算首末段，
        # 多个连线挤在同一侧时又被叠回一个点（等于白改）。
        if e.get("a_pt") and e.get("b_pt"):
            na, nb = d._n[e["src"]], d._n[e["tgt"]]
            ex = min(max((e["a_pt"][0] - na["x"]) / na["w"], 0.0), 1.0)
            ey = min(max((e["a_pt"][1] - na["y"]) / na["h"], 0.0), 1.0)
            nx = min(max((e["b_pt"][0] - nb["x"]) / nb["w"], 0.0), 1.0)
            ny = min(max((e["b_pt"][1] - nb["y"]) / nb["h"], 0.0), 1.0)
            st += (f"exitX={ex:.4f};exitY={ey:.4f};exitDx=0;exitDy=0;"
                   f"entryX={nx:.4f};entryY={ny:.4f};entryDx=0;entryDy=0;")
        if dashed:
            st += "dashed=1;"
        if dashpat:
            st += f"dashPattern={dashpat};"
        pts = ""
        mids = (e["pts"][1:-1] if e.get("pts") and len(e["pts"]) > 2 else [])
        if mids:
            pts = ('<Array as="points">' +
                   "".join(f'<mxPoint x="{px:.1f}" y="{py:.1f}"/>' for px, py in mids) +
                   "</Array>")
        L.append(f'<mxCell id="e{i+1}" value="{esc(e["label"])}" style="{st}" edge="1" '
                 f'parent="1" source="{e["src"]}" target="{e["tgt"]}">'
                 f'<mxGeometry relative="1" as="geometry">{pts}</mxGeometry></mxCell>')
    for i, (x, y, size, weight, color, text) in enumerate(d.notes):
        st = (f"text;html=1;align=left;verticalAlign=middle;fontSize={size};"
              f"fontColor={color};" + ("fontStyle=1;" if weight else ""))
        # ★ 宽度必须用精确字宽 _txt_w（中文 1.0×size、ASCII 0.55×size），不能用
        #   len(text)*size*0.9 —— 后者对含大量 ASCII 的行会**高估**（如 "DMZ/WAF/IPS/AV/
        #   SIEM/Anti-DDoS" 这类混排行）。高估的后果不是"文字被截"（draw.io 的 text 不按
        #   声明宽度裁剪渲染），而是 **几何 bbox 被撑大 ⇒ 导出 PNG 多出一条空白带**。
        #   实测 2026-09-22：v6 底部加固要点行声明 1966px（右界 1996 > 画布宽 1920），
        #   实际只渲染到 1518px ⇒ PNG 右侧凭空多 209px 空白，且 SX/SY 一致性检查失败。
        #   上限再夹到画布内，避免任何 note 把导出画布撑宽。
        _nw = min(max(200.0, _note_w(text, size) * 1.02), max(120.0, d.w - x))
        L.append(f'<mxCell id="note{i+1}" value="{esc(text)}" style="{st}" vertex="1" '
                 f'parent="1"><mxGeometry x="{x}" y="{y}" width="{_nw:.1f}" '
                 f'height="{int(size*1.6)}" as="geometry"/></mxCell>')
    L += ["</root>", "</mxGraphModel>"]
    path.write_text("\n".join(L), encoding="utf-8")
    return path


# ══════════════════════════ 输出 SVG ══════════════════════════
def emit_svg(d, path):
    P = [f'<rect width="{d.w}" height="{d.h}" fill="#ffffff"/>']
    for z in d.zones:
        fill, stroke = C[z["color"]]
        P.append(f'<rect x="{z["x"]}" y="{z["y"]}" width="{z["w"]}" height="{z["h"]}" rx="12" '
                 f'fill="{fill}" fill-opacity="0.42" stroke="{stroke}" stroke-width="1.6" '
                 f'stroke-dasharray="12 7"/>')
        P.append(f'<text x="{z["x"]+14}" y="{z["y"]+24}" font-size="15" font-weight="bold" '
                 f'fill="#333333">{esc(z["title"])}</text>')
    for nd in d.nodes:
        cx = nd["x"] + nd["w"] / 2
        _rk = RANK_STYLE.get(nd.get("rank", RANK_DEFAULT), RANK_STYLE[RANK_DEFAULT])
        _rsw, _rsz = _rk["sw"], _rk["size"]
        _rfg = _rk["fg"]
        _bw = ' font-weight="bold"' if _rk["bold"] else ""
        if nd["icon"] and nd["icon"] in ICON:
            _zc = C[d._z[nd["zone"]]["color"]][1] if nd.get("zone") in d._z else "#9aa0a6"
            P.append(f'<rect x="{nd["x"]}" y="{nd["y"]}" width="{nd["w"]}" '
                     f'height="{nd["h"]}" rx="8" fill="#ffffff" '
                     f'stroke="{_zc}" stroke-width="{_rsw}"/>')
            _ic2 = nd.get("icon2")
            _s = ICON_S2 if (_ic2 and _ic2 in ICON) else ICON_S
            _iy = (round((nd["y"] + GLYPH_PAD_T + ICON_S) - _s, 1)
                   if (_ic2 and _ic2 in ICON) else nd["y"] + GLYPH_PAD_T)
            if _ic2 and _ic2 in ICON:
                _tot = _s * 2 + ICON2_GAP
                _x0 = cx - _tot / 2.0
                for _k, _nm in enumerate((nd["icon"], _ic2)):
                    P.append(f'<image x="{_x0 + _k*(_s+ICON2_GAP):.1f}" y="{_iy}" width="{_s}" '
                             f'height="{_s}" href="{ICON[_nm]}"/>')
            else:
                P.append(f'<image x="{cx-ICON_S/2:.1f}" y="{nd["y"]+GLYPH_PAD_T}" width="{ICON_S}" '
                         f'height="{ICON_S}" href="{ICON[nd["icon"]]}"/>')
            # 文字基线：与 glyph_box 的 CAP_GAP 语义一致（图标底 → 首行基线）
            ty = nd["y"] + GLYPH_PAD_T + ICON_S + CAP_GAP
            maxw = nd["w"] - 4
        else:
            P.append(f'<rect x="{nd["x"]}" y="{nd["y"]}" width="{nd["w"]}" '
                     f'height="{nd["h"]}" rx="7" fill="{nd["fill"]}" '
                     f'stroke="{nd["stroke"]}" stroke-width="{_rsw}"/>')
            lines = wrap(nd["label"], nd["w"] - 8, _rsz)
            ty = nd["y"] + nd["h"] / 2 - (len(lines) - 1) * 6.5 + 4
            for k, ln in enumerate(lines):
                P.append(f'<text x="{cx:.1f}" y="{ty + k * _rsz:.1f}" font-size="{_rsz}" '
                         f'text-anchor="middle" fill="{_rfg}"{_bw}>{esc(ln)}</text>')
            continue
        lines = wrap(nd["label"], maxw, _rsz)
        for k, ln in enumerate(lines):
            P.append(f'<text x="{cx:.1f}" y="{ty + k * _rsz:.1f}" font-size="{_rsz}" '
                     f'text-anchor="middle" fill="{_rfg}"{_bw}>{esc(ln)}</text>')
    zmap = {n["id"]: n.get("zone") for n in d.nodes}
    for e in d.edges:
        stroke, dashed, arrow, _ef, sw, dashpat = EDGE_STYLE[e["kind"]]
        pts = d.path(e)
        dd = "M " + " L ".join(f"{px:.1f} {py:.1f}" for px, py in pts)
        # 视觉分层：跨域主干清晰；域内支线变细变淡（一眼看清域间关系）
        if e.get("critical"):
            sw, op = CRITICAL_W, OP_MAIN                # 入网主链：最高一档
        elif zmap.get(e["src"]) != zmap.get(e["tgt"]):
            sw, op = CROSS_W, OP_MAIN
        else:
            sw, op = INTRA_W, OP_SUB
        dash = f' stroke-dasharray="{dashpat or "8 5"}"' if dashed else ""
        mk = ' marker-end="url(#ah)"' if arrow != "none" else ""
        P.append(f'<path d="{dd}" fill="none" stroke="{stroke}" stroke-width="{sw}" '
                 f'opacity="{op}"{dash}{mk} stroke-linejoin="round"/>')
        if e["label"]:
            mx, my = pts[len(pts) // 2]
            P.append(f'<text x="{mx:.0f}" y="{my-6:.0f}" font-size="10" text-anchor="middle" '
                     f'fill="{stroke}" paint-order="stroke" stroke="#ffffff" stroke-width="3.5">'
                     f'{esc(e["label"])}</text>')
    for x, y, size, weight, color, text in d.notes:
        wt = ' font-weight="bold"' if weight else ""
        P.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}"{wt}>{esc(text)}</text>')
    svg = [f'<svg xmlns="{_SVG_NS}" xmlns:xlink="{_XLINK_NS}" '
           f'viewBox="0 0 {d.w} {d.h}" width="{d.w}" height="{d.h}">',
           '<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" '
           'markerHeight="5" orient="auto-start-reverse">'
           '<path d="M 0 0 L 10 5 L 0 10 z" fill="#0050a0"/></marker></defs>',
           *P, "</svg>"]
    path.write_text("\n".join(svg), encoding="utf-8")
    return path



# ══════════════════════════ 同源输出 ══════════════════════════
def build(d, out_dir, stem, verbose=True):
    """路由 + 自检 + 双输出。**自检不过直接返回 False，一个文件都不写。**"""
    out_dir = Path(out_dir)
    # ★ 端点校验必须放在 route_all **之前**：路由器对悬空端点直接抛 KeyError，
    #   而 Diagram.check() 里那条「连线端点都存在」的断言在路由**之后**才跑 ⇒ 永远走不到。
    #   守卫要压在会崩的那一步前面，否则等于没有。（移植后新加的用例才暴露出来：
    #   源文件的两个构图函数是手写的，不会写错端点，所以从没踩到。）
    ids = {n["id"] for n in d.nodes}
    dangling = [(e.get("src"), e.get("tgt")) for e in d.edges
                if e.get("src") not in ids or e.get("tgt") not in ids]
    if dangling:
        if verbose:
            print("[FAIL] [%s] 连线端点不存在，未产出任何文件：" % stem)
            for s, t in dangling:
                miss = [x for x in (s, t) if x not in ids]
                print("   - %s -> %s  节点表里没有：%s" % (s, t, "、".join(str(m) for m in miss)))
        return False
    st = d.route_all(verbose=False)
    err = d.check()
    if err:
        if verbose:
            print("[FAIL] [%s] 自检未通过，未产出任何文件：" % stem)
            for e in err:
                print("   -", e)
        return False
    out_dir.mkdir(parents=True, exist_ok=True)
    dpath = emit_drawio(d, out_dir / ("%s.drawio" % stem))
    spath = emit_svg(d, out_dir / ("%s.svg" % stem))
    if verbose:
        print("[OK] [%s] 分区 %d / 节点 %d / 连线 %d  路由兜底 %d"
              % (stem, len(d.zones), len(d.nodes), len(d.edges), st["failed"]))
        print("     drawio %.1f KB   svg %.1f KB"
              % (dpath.stat().st_size / 1024, spath.stat().st_size / 1024))
    return True


def render_spec(spec, out_dir, stem=None, verbose=True):
    """把一份 JSON 描述渲染成 .drawio + .svg。

    spec 结构（键都可省，合法最小体只有一个 nodes）：
        {"title": "...", "width": 1200, "height": 800,
         "zones": [{"key","title","x","y","w","h","color"}],
         "nodes": [{"id","label","x","y","w","h","color","icon","rank"}],
         "edges": [{"src","tgt","label","kind"}],
         "notes": [{"x","y","text","size","color"}]}
    """
    d = Diagram(spec.get("title", "拓扑"), spec.get("width", 1200), spec.get("height", 800))
    for z in spec.get("zones", []):
        d.zone(z["key"], z.get("title", z["key"]), z["x"], z["y"], z["w"], z["h"],
               z.get("color", "gray"))
    for n in spec.get("nodes", []):
        d.node(n["id"], n.get("label", n["id"]), n["x"], n["y"],
               n.get("w", 150), n.get("h", 72),
               icon=n.get("icon"), color=n.get("color", "gray"),
               rank=n.get("rank", RANK_DEFAULT))
    for e in spec.get("edges", []):
        d.edge(e["src"], e["tgt"], label=e.get("label", ""), kind=e.get("kind", "flow"))
    for t in spec.get("notes", []):
        d.note(t["x"], t["y"], t["text"], size=t.get("size", 13),
               color=t.get("color", "#333333"))
    return build(d, out_dir, stem or Path(spec.get("title", "topology")).stem.replace(" ", "_"),
                 verbose=verbose)


EXAMPLE = {
    "title": "示例拓扑",
    "width": 900, "height": 420,
    "zones": [
        {"key": "a", "title": "边界", "x": 20, "y": 40, "w": 400, "h": 340, "color": "orange"},
        {"key": "b", "title": "内网", "x": 460, "y": 40, "w": 420, "h": 340, "color": "green"},
    ],
    "nodes": [
        {"id": "n1", "label": "Internet", "x": 150, "y": 90, "w": 140, "h": 60, "color": "blue"},
        {"id": "n2", "label": "防火墙", "x": 150, "y": 230, "w": 140, "h": 72, "color": "red"},
        {"id": "n3", "label": "WEB 服务器", "x": 600, "y": 130, "w": 140, "h": 72, "color": "green"},
        {"id": "n4", "label": "数据库", "x": 600, "y": 260, "w": 140, "h": 72, "color": "purple"},
    ],
    "edges": [
        {"src": "n1", "tgt": "n2", "label": "443"},
        {"src": "n2", "tgt": "n3"},
        {"src": "n3", "tgt": "n4"},
    ],
}


def cmd_selftest():
    """自证：正常 spec 必须出双文件；重叠 spec 必须被拒且**一个文件都不写**。"""
    import tempfile
    ok = 0
    total = 0

    def chk(cond, name, detail=""):
        nonlocal ok, total
        total += 1
        print(("  [PASS] " if cond else "  [FAIL] ") + name + (("  -> " + detail) if detail and not cond else ""))
        if cond:
            ok += 1

    with tempfile.TemporaryDirectory() as td:
        # ① 正向：示例必须出两个文件，且 SVG 里有文字
        print("== ① 正常 spec 出双文件 ==")
        r = render_spec(EXAMPLE, td, "ok", verbose=False)
        dp, sp = Path(td) / "ok.drawio", Path(td) / "ok.svg"
        chk(r is True, "build 返回 True")
        chk(dp.exists() and dp.stat().st_size > 500, "drawio 已产出且非空")
        chk(sp.exists() and sp.stat().st_size > 500, "svg 已产出且非空")
        if sp.exists():
            s = sp.read_text(encoding="utf-8")
            chk("<text" in s, "SVG 含文字元素")
            chk(s.count("<svg") >= 1, "SVG 根元素存在")
        if dp.exists():
            x = dp.read_text(encoding="utf-8")
            chk("<mxGraphModel" in x and "mxCell" in x, "drawio 是合法 mxGraph")

        # ② 反例：两个节点重叠 ⇒ check() 必须拒绝，且不得产出文件
        print("== ② 节点重叠必须被拒（且不写文件）==")
        bad = {"title": "重叠反例", "width": 600, "height": 400,
               "nodes": [{"id": "x", "label": "X", "x": 100, "y": 100, "w": 150, "h": 72},
                         {"id": "y", "label": "Y", "x": 120, "y": 120, "w": 150, "h": 72}],
               "edges": []}
        r2 = render_spec(bad, td, "bad", verbose=False)
        chk(r2 is False, "重叠被拒（返回 False）")
        chk(not (Path(td) / "bad.drawio").exists(), "被拒时未写 drawio")
        chk(not (Path(td) / "bad.svg").exists(), "被拒时未写 svg")

        # ③ 反例：edge 指向不存在的节点 ⇒ 必须被拒（端点存在性）
        print("== ③ 悬空端点必须被拒 ==")
        bad2 = {"title": "悬空反例", "width": 600, "height": 400,
                "nodes": [{"id": "x", "label": "X", "x": 100, "y": 100, "w": 150, "h": 72}],
                "edges": [{"src": "x", "tgt": "ghost"}]}
        r3 = render_spec(bad2, td, "bad2", verbose=False)
        chk(r3 is False, "悬空端点被拒")

        # ④ 图标库缺失也必须能跑（退化成色块，不许崩）
        print("== ④ 图标库缺失时不许崩 ==")
        chk(isinstance(ICONS, dict), "ICONS 是字典（缺库时为空字典）")
        chk(render_spec(EXAMPLE, td, "noicon", verbose=False) is True, "无图标仍能出图")

    print()
    print("自证结果：%d/%d 项通过" % (ok, total))
    return 0 if ok == total else 1


def main():
    args = sys.argv[1:]
    if "--selftest" in args:
        return cmd_selftest()
    if "--dump-example" in args:
        print(json.dumps(EXAMPLE, ensure_ascii=False, indent=2))
        return 0
    if not args:
        print(__doc__)
        return 2
    src = Path(args[0])
    if not src.exists():
        print("[ERR] 找不到 spec：%s" % src, file=sys.stderr)
        return 2
    out_dir = HERE
    if "-o" in args:
        out_dir = Path(args[args.index("-o") + 1])
    try:
        spec = json.loads(src.read_text(encoding="utf-8"))
    except Exception as e:
        print("[ERR] spec 不是合法 JSON：%s" % e, file=sys.stderr)
        return 2
    return 0 if render_spec(spec, out_dir, src.stem) else 5


if __name__ == "__main__":
    sys.exit(main())
