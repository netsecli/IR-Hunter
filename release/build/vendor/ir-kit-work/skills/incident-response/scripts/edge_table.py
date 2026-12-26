# -*- coding: utf-8 -*-
"""从 drawio 源文件提取「边表」——起止节点 + 方向 + 语义类型 + 证据 + 置信度。

为什么必须单独抽这一份
    「方向」与「连线语义」在原链路里被两处各自丢掉了：
      · topo_from_edges.py 用 tuple(sorted([a, b])) 建键 —— A->B 与 B->A 落进同一个桶，
        方向被静默抹平（输出里只能看到 `<-->`）；
      · zone_ownership.py 的 topology.json 顶层只有 zones，**连 edge 字段都没有**，
        36 条边的箭头与颜色在半路整批丢弃。
    把提取逻辑集中到唯一一处、两条链路共用，才不会再次各写一份然后漂移。

判据（全部读图本身得到，不靠设备常识猜）
  起止  ① 直连边：读 source / target 属性；
        ② 浮动边：读 geometry 里 sourcePoint / targetPoint 的**绝对坐标**，
           就近吸附到设备卡片中心。端点只有 1 个或 0 个 ⇒ 记 unresolved，不硬猜。
  方向  startArrow / endArrow ⇒ forward / reverse / both / none。
        drawio 的默认值是 endArrow=classic、startArrow=none，**必须按默认值解析**：
        只看 "endArrow=none in style" 会把 `startArrow=block;endArrow=none`
        这条反向边误判成无向边。
  语义  图例约定（见 LEGEND_SRC）：蓝实线=业务流量 · 橙虚线=管控 · 青虚线=日志 · 红虚线=检测。
        按 (strokeColor, 是否虚线) **精确配对**匹配，**不按色相近似** ——
        近似匹配会把外部图里偏色的 #006EAF 虚线误判成「业务流量」，那是幻觉不是理解。
  弃权  信息不足时字段留 None 并计入 abstain 计数，**绝不用默认值填充**。
        这是「允许弃权但记账」协议在代码里的落地：准确率之外还能量出弃权率。

已知边界
  · 图例表是**内置常量**，不自动从图里读图例文本（外部图图例写法千差万别，
    自动解析容易产生假映射）。要换图例用 legend= 或 --legend-json 显式传入。
  · 吸附是纯几何最近邻，不做线的连续性追踪；密集区域可能吸附到邻格设备。
  · 吸附池**排除 >300px 的分区大框** —— 它们同样带 label（"互联网接入区"之类），
    若入池，靠近分区边界的端点会吸到分区名而不是设备。300px 依据：实测两张真图
    的设备卡片最大 112x77(v10) / 60x60(手绘)，而分区框均 >700x400。
  · ★ 吸附池**默认再剔「分区标题 / 纯文本说明」**（`zone_titles`，见 extract_edges 的
    exclude_titles）。分区标题实测只有 80x40 / 140x40 / 297x19 —— **能穿过 300px 护栏**，
    实测把 G5 一条边的端点吸到了区标题「接入层」。CLI 可用 --keep-titles 复现旧口径。
  · ★ 但上面那道门**只认纯文本 cell** ⇒ **用图形（圆角矩形等）画出来的区标题会被漏剔**：
    端点仍会吸到它，而 titles_detected / titles_in_pool **都看不见**（它压根没被认成标题）。
    16 图实测该情形 **0 例**（窗口内有形状单元 9 个全是真设备）；合成正对照
    tools/_scratch-20260923/G10-图形标题探针.drawio 可复现。
    `stats["titles_gate_rejected"]` 把「几何像标题、却被样式门拦掉」的单元**记账**出来，
    供人工复核 —— 详见 `titles_gate_rejected()`。
  · 端点同一性按**节点 id** 判，不按名字 —— 同名的 HA 双机是两台设备，
    按名字判会把它们之间的链路误当自环丢掉（已实测：手绘图 17 条）。
  · 同名单元按 (y, x) 加 #1/#2 后缀去歧；边记录同时带 src_id / tgt_id，
    名字给人看、id 才是真身份。

用法
    python edge_table.py <图.drawio> [--json out.json] [--max-snap 160]
"""
import argparse
import html
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

TAG = re.compile(r"<[^>]+>")

# 语义图例：**精确配对** (strokeColor 小写, 是否虚线) -> 语义名。
# 键值取自 v10 成图的实测编码（dist/信息中心网络-安全加固版.drawio 的四种连线样式）：
#   #0050a0 实线                        -> 业务流量  （图例：蓝实线 = 业务流量）
#   #b8860b 虚线 dashPattern=6 4        -> 管控      （图例：橙虚线 = 策略下发与管控）
#   #10739e 虚线 dashPattern=3 4        -> 日志      （图例：青虚线 = 日志采集）
#   #b85450 虚线 dashPattern=8 3 2 3    -> 检测      （图例：**红点划线** = 检测与响应）
# 三点注意：
#   1) 三种非蓝连线 dashed 全 =1 ⇒ **颜色才是它们之间的判别器**，dashed 只分实线/非实线。
#   2) 「虚线 vs 点划线」的差别落在 dashPattern（6 4 / 3 4 vs 8 3 2 3），已记入 evidence。
#   3) 键里保留 dashed 是**故意从严**：色与虚实要同时对上，宁弃权不猜 —— 只按色相近似
#      会把外部图里偏色的 #006EAF 虚线误判成业务流量（那是幻觉，不是理解）。
LEGEND = {
    ("#0050a0", False): "业务流量",
    ("#b8860b", True): "管控",
    ("#10739e", True): "日志",
    ("#b85450", True): "检测",
}
LEGEND_SRC = ("v10 图内图例（跨 note2+note3 两个文本单元）：蓝实线=业务流量 / "
              "橙虚线=策略下发与管控 / 青虚线=日志采集 / 红点划线=检测与响应")

# 方向 -> 打印记号（none 表示图上没画箭头，不是「双向」）
ARROW_TOKEN = {"forward": "->", "reverse": "<-", "both": "<->", "none": "--"}

_IMG_LABEL_FALLBACK = "(无名图标)"


def txt(s):
    """drawio 的 value 可能带 HTML 标签与多重实体转义，逐层剥干净。"""
    if not s:
        return ""
    s = re.sub(r"<br\s*/?>", "/", s)
    s = TAG.sub("", s)
    s = html.unescape(html.unescape(s))
    return re.sub(r"\s+", " ", s).strip()


def _sty(style, key, default=None):
    """从 drawio style 串取一个属性值（只匹配完整键，避免命中 xxxArrow= 之类）。"""
    m = re.search(r"(?:^|;)" + re.escape(key) + r"=([^;]*)", style or "")
    return m.group(1) if m else default


def parse_cells(src):
    """读 .drawio 的 mxCell 列表。注意：压缩(diagram 为 base64+deflate)的会抛错。"""
    root = ET.fromstring(Path(src).read_text(encoding="utf-8", errors="replace"))
    model = root if root.tag == "mxGraphModel" else root.find(".//mxGraphModel")
    if model is None:
        raise ValueError(
            f"未找到 mxGraphModel：可能不是 drawio 文件，或 diagram 被压缩"
            f"（压缩的需先 base64+inflate 解出）: {src}")
    return model.find("root").findall("mxCell")


def build_vertices(cells):
    V = {}
    for c in cells:
        g = c.find("mxGeometry")
        if g is None:
            continue

        def f(a, g=g):
            v = g.get(a)
            if v is None:          # drawio 省略默认值 0，不能当 None
                return 0.0
            try:
                return float(v)
            except (TypeError, ValueError):
                return 0.0

        V[c.get("id")] = dict(
            id=c.get("id"), val=txt(c.get("value")), style=c.get("style") or "",
            parent=c.get("parent"), v=c.get("vertex") == "1", e=c.get("edge") == "1",
            x=f("x"), y=f("y"), w=f("width"), h=f("height"))
    return V


def abs_pos(V, n):
    """沿 parent 链累加 group 容器偏移 —— 子节点坐标是相对父容器的。"""
    x, y = n["x"], n["y"]
    p = V.get(n["parent"])
    guard = 0
    while p is not None and guard < 40:
        if p["style"].startswith("group"):
            x += p["x"]
            y += p["y"]
        p = V.get(p["parent"])
        guard += 1
    return x, y


def build_units(V, exclude_ids=None, exclude_titles=False):
    """可吸附单元：有名字的顶点 + 图标。
    exclude_ids   : 要排除的顶点 id 集（布局链路用来剔掉「分区标题」；
                    边表链路不传 ⇒ 行为与加参数之前逐字节一致）。
    exclude_titles: 是否**自动**把 `zone_titles()` 命中的「分区标题 / 纯文本说明」剔掉。
                    ★ 默认 **False** —— 低层原语保持「所见即所建」，由调用方决定；
                      交付口径（CLI / extract_edges 自建池）默认 **True**，见 extract_edges。
                    副作用（有意）：图标「≈最近有名节点」的挂名也会跳过标题 ⇒
                      原来吸到区标题的图标会退化成「(无名图标)」。这是**去掉错误归属**，
                      符合「允许弃权但记账」，不是能力下降。

    图标本身无名，就近挂到 <=110px 的最近有名节点上，得到 "≈设备名" ——
    否则图上大量图标会全部退化成无名点，边表就没了意义。
    """
    named, icons = [], []
    _skip = set(exclude_ids or ())
    if exclude_titles:
        _skip |= zone_titles(V)[0]
    for n in V.values():
        if not n["v"]:
            continue
        x, y = abs_pos(V, n)
        w, h = n["w"] or 0.0, n["h"] or 0.0
        rec = dict(id=n["id"], label=n["val"], cx=x + w / 2, cy=y + h / 2, w=w, h=h)
        if "shape=image" in n["style"]:
            icons.append(rec)
        elif n["val"] and w <= 300 and h <= 300:
            # 排除分区大框：它们也带 label，进池会让端点吸到分区名而不是设备。
            # 再排除「分区标题」：它是大框左上角内侧的小文本 cell（实测 80x40），
            # 尺寸能穿过 300px 护栏 ⇒ 会被当设备吸进池（实测污染生产图 3 条边）。
            if n["id"] in _skip:
                continue
            named.append(rec)
    for ic in icons:
        if named:
            b = min(named, key=lambda u: (u["cx"] - ic["cx"]) ** 2 + (u["cy"] - ic["cy"]) ** 2)
            d = ((b["cx"] - ic["cx"]) ** 2 + (b["cy"] - ic["cy"]) ** 2) ** 0.5
            if d <= 110:
                ic["label"] = f"≈{b['label']}"
        if not ic["label"]:
            ic["label"] = _IMG_LABEL_FALLBACK
    return disambiguate(named + icons)


def disambiguate(units):
    """同名单元去歧：HA 双机常同名，按 (y, x) 加 #1/#2。

    不去歧的后果实测过：边表里两条链路长得一模一样（出现 ('≈防火墙/IPS',)
    这种同名单元素对），无法区分是哪一台。幂等，可重复施加。
    """
    buckets = {}
    for u in units:
        buckets.setdefault(u["label"], []).append(u)
    for lb, us in buckets.items():
        if len(us) > 1:
            us.sort(key=lambda u: (round(u["cy"]), round(u["cx"])))
            for i, u in enumerate(us, 1):
                u["label"] = f"{lb}#{i}"
    return units


# ---------------------------------------------------------------- 分区标题识别
# 分区/面板框：任一边 > 300px。与 layout_semantics 同值（判据**唯一定义在本文件**）。
ZONE_MIN = 300
# 分区标题判据：文本 cell 落在某大框「左上角内侧」。实测生产图 5/5 命中，
# 且与设备名有清晰区分度（设备名 dy 通常 >180）。
TITLE_DX, TITLE_DY = 45, 35
# ★ 样式门：必须是 drawio 的**纯文本 cell**（style 以 text 开头，无填充/描边/形状）。
#   为什么几何判据必须配这道门（2026-09-23 第四轮实测）：
#     真·分区标题（R3 5 / G4 3 / G5 1）与 v10 的图例说明（4）**全是** `text;…`；
#     而「网络安全架构-改进版」的写法是「大框自带区名 + 框内左上角第一格放设备」——
#     几何位置与大框自带标题**完全重合** ⇒ 只按几何判会把 9 台真设备
#     （核心交换机 / IAM / CSPM…）当成标题剔出吸附池（实测）。
#   语义上这条门也更硬：**纯文本 cell 不是设备**，不该进吸附池。
_TEXT_CELL_RE = re.compile(r"^text(?:;|$)")


def is_text_cell(style):
    """drawio 纯文本 cell（无形状、无填充、无描边）。"""
    return bool(_TEXT_CELL_RE.match((style or "").strip()))


def _title_scan(V):
    """扫一遍「大框左上角窗口」—— **唯一实现**（`zone_titles` 与
    `titles_gate_rejected` 都由它派生）。

    返回 `(accepted, rejected)`：
      accepted  `[(分区框 id, cell)]` —— 每个大框最多 1 个（先最靠上、再最靠左）
      rejected  `[{id,label,zone,w,h}]` —— 几何命中、但**不是纯文本 cell**，
                被样式门拦掉；按 id 去重。**只用于诊断/记账，不参与判定。**

    判据（两条**同时**满足）：
      ① 小 cell（w≤300 且 h≤300）落在某个 >300px 大框的左上角内侧
         （dx∈[-5,45], dy∈[-5,35]）；
      ② 该 cell 是**纯文本 cell**（`is_text_cell`）。

    ⚠ 判据 ① 单独用会误伤真设备 —— 见 `_TEXT_CELL_RE` 注释里的实测。
    ★ 判据 ② 也**不是免费的**：用图形画出来的区标题会被漏剔（静默污染），
      实测与正对照见 `titles_gate_rejected()`。
    """
    boxes = [n for n in V.values()
             if n["v"] and (n["w"] > ZONE_MIN or n["h"] > ZONE_MIN)]
    accepted, rejected, seen = [], [], set()
    for b in boxes:
        bx, by = abs_pos(V, b)
        hit = None
        for t in V.values():
            if not t["v"] or not t["val"] or t["id"] == b["id"]:
                continue
            if t["w"] > ZONE_MIN or t["h"] > ZONE_MIN:
                continue
            tx, ty = abs_pos(V, t)
            if not (-5 <= tx - bx <= TITLE_DX and -5 <= ty - by <= TITLE_DY):
                continue
            if is_text_cell(t["style"]):
                if hit is None or (ty, tx) < hit[0]:
                    hit = ((ty, tx), t)
            elif t["id"] not in seen:
                seen.add(t["id"])
                rejected.append(dict(id=t["id"], label=t["val"], zone=b["id"],
                                     w=t["w"], h=t["h"]))
        if hit:
            accepted.append((b["id"], hit[1]))
    return accepted, rejected


def zone_titles(V):
    """(标题 cell id 集合, {分区框 id: 标题文本}) —— **唯一定义**。

    （layout_semantics.zone_titles 只是转发本函数，第四轮把两份实现合并。）
    每个大框最多取 1 个（先最靠上、再最靠左）。判据与取舍见 `_title_scan`。
    """
    titles, zname = set(), {}
    for bid, t in _title_scan(V)[0]:
        titles.add(t["id"])
        zname[bid] = t["val"]
    return titles, zname


def titles_gate_rejected(V):
    """几何窗口命中、却被**样式门**拦掉的单元（诊断用，不参与判定）。

    存在的理由：样式门是「防误伤设备 ↔ 防漏剔图形化标题」之间的取舍。
    实测（16 图 + 1 张合成正对照 G10-图形标题探针.drawio）：
      · 16 图窗口内的有形状单元共 9 个，**全是真设备**（`Internet 匿名攻击者`、
        `Anti-DDoS 清洗 串接 / 近源清洗`、`负载均衡 / 集群 ×2`、`核心交换机 ×2 HA` …）
        ⇒ 拦对了，**0 例真漏剔**；
      · 但把同样画法用在**区标题**上（合成图 `title1`）时，该标题**不会被剔** ⇒
        端点吸到标题上（静默污染），而 `titles_detected` / `titles_in_pool`
        **都看不见它**（它压根没被认成标题）。
    ⇒ 本函数把这一类**记账**出来。**本键非空时逐条人工复核**：
      「它到底是设备，还是被画成图形的区标题」。
    """
    return _title_scan(V)[1]


# 两端点几何分离超过该距离、却被吸到同一单元 ⇒ 记为「可疑丢弃」（见 extract_edges）。
_SUSPECT_GAP = 20.0


def _flow_points(g):
    """按 drawio 语义取端点序列：起点 -> 中间拐点… -> 终点。"""
    pts = []

    def add(el):
        # drawio 会**省略默认值 0**（实测手绘图 2 处 sourcePoint 只有 y）。
        # 顶点侧早就处理了这个坑（见 build_vertices 注释），端点侧曾经漏掉 ——
        # 缺 x 的点被整个丢弃 ⇒ 该边只剩 1 个端点 ⇒ 整条边从边表**静默消失**。
        def num(a):
            v = el.get(a)
            if v is None:
                return 0.0
            try:
                return float(v)
            except (TypeError, ValueError):
                return None

        x, y = num("x"), num("y")
        if x is not None and y is not None:
            pts.append((x, y))

    sp = g.find("mxPoint[@as='sourcePoint']")
    if sp is not None:
        add(sp)
    arr = g.find("Array")
    if arr is not None:
        for p in arr.findall("mxPoint"):
            add(p)
    tp = g.find("mxPoint[@as='targetPoint']")
    if tp is not None:
        add(tp)
    return pts


def _val_of(V, uid):
    """直连端点若不在吸附池里（如被尺寸护栏排除的大框），退回顶点自带 label。"""
    n = V.get(uid)
    return (n["val"] or None) if n else None


def _snap_unit(pt, pool, max_d):
    """就近吸附到一个可吸附单元；返回**单元本身**（保留 id），超距则 None。"""
    if not pool:
        return None
    b = min(pool, key=lambda u: (u["cx"] - pt[0]) ** 2 + (u["cy"] - pt[1]) ** 2)
    d = ((b["cx"] - pt[0]) ** 2 + (b["cy"] - pt[1]) ** 2) ** 0.5
    if max_d is not None and d > max_d:
        return None
    return b if b["label"] else None


def arrow_direction(style):
    """(方向, 证据)。drawio 默认 endArrow=classic、startArrow=none。"""
    ea = _sty(style, "endArrow", "classic")
    sa = _sty(style, "startArrow", "none")
    fwd = ea not in ("none", "", None)
    bwd = sa not in ("none", "", None)
    d = ("both" if (fwd and bwd) else
         "forward" if fwd else
         "reverse" if bwd else "none")
    return d, f"endArrow={ea},startArrow={sa}"


def semantic_kind(style, legend=None):
    """(语义名|None, 颜色证据)。按 (strokeColor, 虚实) 精确配对，不做色相近似。"""
    legend = LEGEND if legend is None else legend
    col = _sty(style, "strokeColor", None)
    dashed = "dashed=1" in (style or "")
    dp = _sty(style, "dashPattern", None)
    # 图例把「虚线」与「点划线」分开说（dashPattern 6 4 / 3 4 vs 8 3 2 3），
    # 这一步要把 dashPattern 一并记进证据，不能丢。
    shape = (f"虚线(dashPattern={dp})" if dp else "虚线") if dashed else "实线"
    if col is None:
        return None, f"strokeColor=缺省(drawio默认黑),{shape}（不在图例内）"
    kind = legend.get((col.lower(), dashed))
    if kind is None:
        return None, f"strokeColor={col},{shape}（不在图例内）"
    return kind, f"strokeColor={col},{shape}"


def _snap_pair(p1, p2, pool, max_d, eps=1.0):
    """一条浮动边的两个端点**联合**吸附 —— 防「等距平局 ⇒ 两端吸成同一单元」。

    ★ 缺陷来源（验证集 G8 复现，最初在构造 G6 时意外触发）
      节点框**紧贴（零间隙）**时，端点恰好落在两框之间的**等距点**上（Δ=0），
      `min()` 的平局规则按池内顺序取，于是**两端都吸到同一个单元**
      ⇒ 该边被当自环 `skipped_same` 静默丢弃，**且不产生任何报错**。
      实测：G8 两条边全部丢失（召回 0.0）；伙伴手绘图 63 条边里 13 条走了这条路。

    规则（保守，只救"确实无损"的）
      先各自取最近；若两端落到同一单元，则在「各端前二候选」的组合里找**单元互不相同**
      的分配，且总距离不得超过原值 + eps 像素。设 eps 而不是"只看严格平局"，是为了吸收
      坐标取整带来的微小不对称；反过来，若第二个候选远在天边（真的都在同一张卡上，
      如合法的自环/短线），总距离会超 eps ⇒ 维持丢弃，**不会硬拆出假边**。
    """
    def top2(pt):
        ds = []
        for i, u in enumerate(pool):
            d = ((u["cx"] - pt[0]) ** 2 + (u["cy"] - pt[1]) ** 2) ** 0.5
            if max_d is None or d <= max_d:
                ds.append((d, i, u))
        ds.sort(key=lambda t: (t[0], t[1]))
        return ds[:2]

    c1, c2 = top2(p1), top2(p2)
    if not c1 or not c2:
        return None, None
    if c1[0][2]["id"] != c2[0][2]["id"]:
        return c1[0][2], c2[0][2]
    base = c1[0][0] + c2[0][0]
    best = None
    for d1, _, u1 in c1:
        for d2, _, u2 in c2:
            if u1["id"] == u2["id"]:
                continue
            tot = d1 + d2
            if tot <= base + eps and (best is None or tot < best[0]):
                best = (tot, u1, u2)
    return (best[1], best[2]) if best else (c1[0][2], c2[0][2])


def extract_edges(src, snap=None, max_snap=None, legend=None, exclude_titles=True):
    """提取边表。

    src           : .drawio 路径
    snap          : [{'id','label','cx','cy'}]，为 None 时自行从顶点构建（含图标≈归属）
    max_snap      : 浮动端点吸附的最大距离；None = 不设上限
    legend        : {(color小写, dashed): 语义名}
    exclude_titles: 自建吸附池时是否剔掉「分区标题 / 纯文本说明」——**交付口径默认 True**。
                    ★ 只在 `snap is None` 时生效；调用方传了池子就由调用方自己决定。
                      此时 `stats['titles_in_pool']` 仍会如实报告**还剩几个标题在池里**，
                      否则「传了池子于是没剔」会静默发生，谁也发现不了。
                    `stats['titles_gate_rejected']` 另记「几何像标题、却被样式门拦掉」的单元
                      —— 用来暴露**用图形画出来的区标题**这类静默漏剔（上面三个键对它是盲的）。

    返回 (edges, stats)。edges 每项：
      id / src / tgt / bind(direct|float) / direction / kind / confidence / evidence
    stats 里 direction 与 kind 是分布，abstain_* 是「图上读不到」的条数。
    """
    legend = LEGEND if legend is None else legend
    cells = parse_cells(src)
    V = build_vertices(cells)
    title_ids, _ = zone_titles(V)      # 总是探测（只读，仅用于记账/报告）
    snap_built = snap is None          # 池子是本次自建的吗（决定 titles_excluded 有没有意义）
    if snap is None:
        snap = build_units(V, exclude_titles=exclude_titles)
    else:
        disambiguate(snap)        # 外部传入的吸附池同样要去歧（幂等）
    by_id = {u["id"]: u for u in snap if u.get("id")}
    # 吸附池 = 全部单元（含无名图标 —— 每张卡片/图标都是独立物理节点）。
    # 只放"有名的"会让整片无名区域一起吸到同一个远处节点，把不同设备合并成一台。
    pool = [u for u in snap if u.get("id")]

    stats = dict(total=0, direct=0, float=0, unresolved=0, no_geometry=0,
                 skipped_same=0, tie_recovered=0, abstain_direction=0, abstain_kind=0,
                 direction={}, kind={}, legend_src=LEGEND_SRC,
                 suspect_dropped=[],
                 # ★ 缺口 C 的可观测性 —— 三个数字**一起看**才有意义：
                 #   titles_detected  图上识别出的分区标题/纯文本说明总数
                 #   titles_excluded  本次**真的从池里剔掉**的（池由调用方传入时恒为 []）
                 #   titles_in_pool   **还留在池里的** —— 交付口径下必须是 []
                 titles_detected=len(title_ids),
                 titles_excluded=([{"id": i, "label": V[i]["val"]}
                                   for i in sorted(title_ids)] if (snap_built and exclude_titles)
                                  else []),
                 titles_in_pool=[u["id"] for u in pool if u.get("id") in title_ids],
                 #   titles_gate_rejected  几何像标题、但被**样式门**拦掉的单元（诊断）。
                 #     ★ 为什么单列：'用图形画出来的区标题' 不会被 titles_detected 计入，
                 #       所以上面三个键对它是**盲的** —— 只有本键看得见，本键非空即需人工复核。
                 #     16 图实测：ARCH-IMP 9 条（全是真设备，拦对了）/ 其余 15 张 0 条。
                 titles_gate_rejected=titles_gate_rejected(V))
    dir_c, kind_c, edges = {}, {}, []

    for c in cells:
        if c.get("edge") != "1":
            continue
        g = c.find("mxGeometry")
        if g is None:
            stats["no_geometry"] += 1
            continue
        stats["total"] += 1
        st = c.get("style") or ""
        sid, tid = c.get("source"), c.get("target")

        # --- 起止 ---
        # 同一性按 **id** 判，不按名字：同名的 HA 双机是两台设备，
        # 按名字判会把它们之间的链路误当自环丢掉（实测手绘图因此误丢 17 条）。
        if sid and tid:
            bind = "direct"
            stats["direct"] += 1
            if sid == tid:
                stats["skipped_same"] += 1
                continue
            sl = by_id.get(sid, {}).get("label") or _val_of(V, sid)
            tl = by_id.get(tid, {}).get("label") or _val_of(V, tid)
            ua_id, ub_id = sid, tid
        else:
            bind = "float"
            stats["float"] += 1
            pts = _flow_points(g)
            if len(pts) >= 2:
                # 两端**联合**吸附：各自就近吸附会在「两框等距」时把两端吸成同一单元，
                # 该边随即被当自环丢掉且不报错（实测手绘图 13 条、G8 两条，详见 _snap_pair）。
                ua, ub = _snap_pair(pts[0], pts[-1], pool, max_snap)
                # 记账：单独吸附会丢、联合吸附救回 —— 证据用数字给，不靠印象
                sa = _snap_unit(pts[0], pool, max_snap)
                sb = _snap_unit(pts[-1], pool, max_snap)
                if (sa is not None and sb is not None and sa["id"] == sb["id"]
                        and ua is not None and ub is not None
                        and ua["id"] != ub["id"]):
                    stats["tie_recovered"] += 1
            else:
                ua = ub = None
            if ua is None or ub is None:
                stats["unresolved"] += 1
                continue
            if ua["id"] == ub["id"]:
                stats["skipped_same"] += 1
                # 两端点几何上分离得远超坐标取整噪声，却被「各自最近」吸到**同一单元**
                # ⇒ 很可能是一条**真实边**被吸附合并掉了（手绘图实测 13 条，其中 4 条
                # 把两端点连线延长 27~50px 即命中另一台设备）。
                # 默认行为**保持不变**（保守丢弃），但把明细挂出来 —— 不让它静默消失。
                gap = ((pts[0][0] - pts[-1][0]) ** 2
                       + (pts[0][1] - pts[-1][1]) ** 2) ** 0.5
                if gap >= _SUSPECT_GAP:
                    stats["suspect_dropped"].append(dict(
                        id=c.get("id"), gap=round(gap, 2), snapped_to=ua["label"],
                        p0=[round(pts[0][0], 2), round(pts[0][1], 2)],
                        p1=[round(pts[-1][0], 2), round(pts[-1][1], 2)]))
                continue
            sl, tl = ua["label"], ub["label"]
            ua_id, ub_id = ua["id"], ub["id"]
        if not sl or not tl:
            continue

        # --- 方向 ---
        direction, ev_dir = arrow_direction(st)
        dir_c[direction] = dir_c.get(direction, 0) + 1
        if direction == "none":
            stats["abstain_direction"] += 1

        # --- 语义 ---
        kind, ev_col = semantic_kind(st, legend)
        kind_c[kind or "（未标注）"] = kind_c.get(kind or "（未标注）", 0) + 1
        if kind is None:
            stats["abstain_kind"] += 1

        # --- 置信度：三项齐全=high，缺一=medium，只有起止=low ---
        if direction != "none" and kind:
            conf = "high"
        elif direction != "none" or kind:
            conf = "medium"
        else:
            conf = "low"

        edges.append(dict(id=c.get("id"), src=sl, tgt=tl,
                          src_id=ua_id, tgt_id=ub_id, bind=bind,
                          direction=direction, kind=kind, confidence=conf,
                          evidence=f"{ev_dir}; {ev_col}"))

    stats["direction"] = dir_c
    stats["kind"] = kind_c
    return edges, stats


def main() -> int:
    ap = argparse.ArgumentParser(description="提取 drawio 边表（起止/方向/语义/证据）")
    ap.add_argument("src", help=".drawio 源文件")
    ap.add_argument("--json", help="把边表与统计写到此 JSON")
    ap.add_argument("--max-snap", type=float, default=None,
                    help="浮动端点吸附最大距离（默认不限）")
    ap.add_argument("--keep-titles", action="store_true",
                    help="旧口径：把分区标题/纯文本说明留在吸附池里（默认已剔除）")
    args = ap.parse_args()

    edges, est = extract_edges(args.src, max_snap=args.max_snap,
                               exclude_titles=not args.keep_titles)
    print(f"{Path(args.src).name} | 边 {est['total']} 条 "
          f"| 直连 {est['direct']} / 浮动 {est['float']} / 未吸附 {est['unresolved']}"
          f" / 自环丢 {est['skipped_same']}（其中联合吸附救回 {est['tie_recovered']}）")
    print(f"吸附池标题：识别 {est['titles_detected']} 个 / 剔除 {len(est['titles_excluded'])} 个"
          f" / ★ 还在池里 {len(est['titles_in_pool'])} 个"
          f"（{'--keep-titles 旧口径' if args.keep_titles else '交付口径'}）")
    if est.get("titles_gate_rejected"):
        print(f"  ★ 被样式门拦下 {len(est['titles_gate_rejected'])} 个（几何像区标题，但**有形状**）"
              f"—— 若其中确有用图形画的区标题，就是漏剔；明细见 --json")
    if est.get("suspect_dropped"):
        print(f"  ★ 可疑丢弃 {len(est['suspect_dropped'])} 条（两端点分离 ≥"
              f" {_SUSPECT_GAP:.0f}px 却被吸到同一单元）—— 明细见 --json，可能含真实边")
    print(f"方向：{est['direction']}  ← 弃权 {est['abstain_direction']} 条（图上无箭头）")
    print(f"语义：{est['kind']}  ← 弃权 {est['abstain_kind']} 条（颜色不在图例）")
    print(f"图例依据：{est['legend_src']}")
    print(f"\n{'起止':<34} {'方向':<9} {'语义':<8} 置信")
    for e in edges:
        pair = f"{e['src'][:15]} {ARROW_TOKEN[e['direction']]} {e['tgt'][:15]}"
        print(f"  {pair:<32} {e['direction']:<9} {str(e['kind'] or '—'):<8} {e['confidence']}")
    if args.json:
        Path(args.json).write_text(
            json.dumps({"source": str(args.src), "edges": edges, "edge_stats": est},
                       ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n已写入 {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
