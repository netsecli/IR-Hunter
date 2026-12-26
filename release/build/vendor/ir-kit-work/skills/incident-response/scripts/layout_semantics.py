#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""布局语义推断 —— 从图的**几何布局**推断数据流结构。

为什么需要它（缺口）
    「解析连线属性」这条路在真实生产图上必然全弃权：实测生产图 63/63 条
    endArrow=none（作者根本没画箭头）、62/63 灰色（无图例无颜色）。方向与语义
    在那张图的属性里**物理不存在**，任何工具都读不出来。
    但布局本身编码了深度：实测生产图 Spearman(hop, y) = 0.964 ——
    纵向位置几乎就是一个设备到 Internet 的拓扑深度。本模块把这条规律做成能力。

★ 这是「推断」不是「读取」—— 可信度根本不同
    边表（edge_table）读的是图上写着的属性  ⇒ observed
    本模块推的是布局的统计规律            ⇒ inferred
    因此每条结论都带 basis 字段，且整体受 ρ 门控：
        |ρ| ≥ 0.80        → pass     布局确实编码深度，层级标 high
        0.50 ≤ |ρ| < 0.80 → warn     部分可信，层级标 medium
        |ρ| < 0.50        → abstain  ★ 布局不编码深度 ⇒ 不给可信层级
    ★ 门控不是装饰：把同一张图的 y 随机打乱后 ρ 会塌到 0 附近，此时硬给层级
      就是**幻觉**。「y 置换实验」可证伪门控确实会触发（见 dist 报告）。

★ 根识别的两级守卫（第二轮新增，修缺口 T2）
    ρ 只证明"某个根下 y 与深度同序"，**不能证明根是对的** —— 根错则整张层级表
    方向全反，而 |ρ| 依然很高（实测 G6：ρ 实测 +1.0 / 真值 −1.0，门控完全无感）。
    ⇒ 根证据分三级，两条守卫兜底：
        name-exact / name-substring          有名字依据   → 照常门控
        name-substring-ambiguous（≥2 个命中） 依据只有一半 → 门控封顶 warn
        geometry-only（最上方的有连线节点）   只有几何依据 → ★ 若另一端 |ρ| 也 ≥0.80
                                              ⇒ 方向客观不可判 ⇒ abstain（且不出主链）

四项能力的依据（各自的判据都不靠设备常识猜）
    纵向层级   hop（图论距离，沿边表 BFS）与 y 的秩相关 —— 关系是**统计的**，故受门控
    主干链     从根出发、每步 y 严格下行的最长链（DAG 上求最长路径）
    HA 双机对  同名 + 横向相邻。**不用虚线判据** —— 实测生产图 11 条 dashed
               里只有 6 条两端同名，拿虚线当心跳标志会有 5/11 假阳性（已证伪）
    分区归属   复用 zone_ownership 的虚线框判据（保证两条链路口径一致）

与 zone_ownership 的口径差异（遗留项 6，**已缩小**）
    分区框识别两边同源（find_zones）；
    ★ 标题命名：本模块**已改为委托 `edge_table.zone_titles`**（第四轮合并为唯一定义），
      与 edge_table 侧完全同源；只剩 `zone_ownership` 仍用相对高度带 --title-band 0.16。
    两者在两张已知图上给出同一组标题，未观察到冲突 —— 仍未统一。

用法
    python layout_semantics.py <图.drawio> [--json out.json] [--root 名字]
"""
import argparse
import json
import math
import re
import sys
from collections import defaultdict, deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from edge_table import (_IMG_LABEL_FALLBACK, abs_pos, build_units,  # noqa: E402
                        build_vertices, extract_edges, parse_cells,
                        is_text_cell, ZONE_MIN, TITLE_DX, TITLE_DY,  # noqa: F401
                        zone_titles as _ed_zone_titles)
from zone_ownership import canvas_extent, find_zones  # noqa: E402

# 根节点候选名（小写比较）。真实图的出口命名有限，先按名字认；认不出用启发式
# （最上方的有连线节点）；再认不出就 abstain —— 不硬猜，因为根错则整张层级表全错。
ROOT_CANDIDATES = ("internet", "互联网", "外网", "公网", "wan", "isp",
                   "运营商", "internet出口", "出口", "广域网")

# ★ 入口词表（第二轮新增）：**子串**匹配，专治「核心出口路由器」这类含入口词、
# 但整体不等于候选名的命名（实测 G6 的根名正是它）。精确匹配优先级更高，压过本表。
#   · CJK 词直接子串匹配；
#   · ASCII 词要求**词边界**，否则 internet / wan / isp 会在英文设备名里误命中。
ENTRY_WORDS_CJK = ("互联网", "公网", "外网", "广域网", "出口", "运营商")
ENTRY_WORDS_ASCII = ("internet", "wan", "isp")
_ENTRY_ASCII_RE = tuple(re.compile(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])")
                        for w in ENTRY_WORDS_ASCII)

# 分区/面板框与标题判据 —— **定义已上移到 edge_table（唯一定义）**，此处只做转出
# （见文件顶部的 import），保证 `LS.ZONE_MIN` / `LS.TITLE_DX` / `LS.TITLE_DY` 这类
# 既有引用不失效。原来是两处各写一份 ⇒ 改一处忘一处就会静默漂移。

# ρ 门控
RHO_PASS, RHO_WARN = 0.80, 0.50

# HA 判据：同名 + 横向相邻。
#   · DX_MIN 下限：两台真实设备不可能完全重合；dx≈0 的是**同一设备的多个
#     重叠图形元素**（实测 v10 每个节点含多个重叠 image cell，会被误检成 15+ 对）。
#   · 基础名等于「(无名图标)」一律排除 —— 无名图标是图形，不是设备位。
HA_DY, HA_DX, HA_DX_MIN = 25, 300, 20
# 名字里声明冗余的关键词（v10 式画法）
HA_NAME_RE = re.compile(r"×\s*\d|HA|主\s*/\s*备|主备|堆叠|双机|双活|冗余")

# 结果只统计「可达且样本足够」时的门控；少于 4 个样本无法算秩相关
MIN_N = 4


def spearman(xs, ys):
    """秩相关（并列取平均秩）。返回 (rho, n)。"""
    n = len(xs)
    if n < MIN_N:
        return None, n

    def rank(a):
        idx = sorted(range(n), key=lambda i: a[i])
        r = [0.0] * n
        i = 0
        while i < n:
            j = i
            while j + 1 < n and a[idx[j + 1]] == a[idx[i]]:
                j += 1
            avg = (i + j) / 2.0 + 1.0
            for k in range(i, j + 1):
                r[idx[k]] = avg
            i = j + 1
        return r

    rx, ry = rank(xs), rank(ys)
    mx, my = sum(rx) / n, sum(ry) / n
    num = sum((rx[i] - mx) * (ry[i] - my) for i in range(n))
    den = math.sqrt(sum((rx[i] - mx) ** 2 for i in range(n))
                    * sum((ry[i] - my) ** 2 for i in range(n)))
    return (num / den if den else 0.0), n


def zone_titles(V):
    """(标题 cell id 集合, {分区框 id: 标题文本})。

    ★ 判据**定义在 `edge_table.zone_titles`**（唯一定义），本函数只做转发 ——
      第四轮把两处实现合并，消除「同一件事两个口径」的漂移风险。
    判据：大框左上角内侧（dx∈[-5,45], dy∈[-5,35]）**且**是纯文本 cell。
      ★ 纯文本门是必须的：没有它，「大框自带区名 + 框内左上角放设备」的画法
        会把真设备当成标题剔掉（实测 9 台，见 edge_table._TEXT_CELL_RE 注释）。
    """
    return _ed_zone_titles(V)


def build_adj(edges):
    """边表 -> 无向邻接表（键 = 单元 label）。"""
    adj = defaultdict(set)
    for e in edges:
        a, b = e["src"], e["tgt"]
        if a and b and a != b:
            adj[a].add(b)
            adj[b].add(a)
    return adj


def _norm_label(lb):
    """规范化标签：去 #N 后缀、去 ≈ 前缀、小写。"""
    return re.sub(r"#\d+$", "", lb).lstrip("≈").strip().lower()


def _is_note_label(lb):
    """说明句判据（与 find_ha_pairs 同口径）：含句号，或以 ①②③… 序号开头。"""
    return "。" in lb or bool(re.match(r"^[①②③④⑤⑥⑦⑧⑨⑩]", lb.strip()))


def entry_word_hits(units):
    """入口词**子串**命中（不含精确候选名）。返回 unit 列表，按 (y, x) 排序。"""
    hits = []
    for u in units:
        lb = u["label"]
        if _is_note_label(lb):          # 说明句不是设备名，不参与
            continue
        base = _norm_label(lb)
        if any(w in base for w in ENTRY_WORDS_CJK) or any(rx.search(base)
                                                          for rx in _ENTRY_ASCII_RE):
            hits.append(u)
    hits.sort(key=lambda u: (u["cy"], u["cx"]))
    return hits


def other_extreme(units, adj, root):
    """与 root 相对的另一端（同轴上最远的有连线节点）。供对称歧义守卫用。"""
    by = {u["label"]: u for u in units}
    r = by.get(root)
    linked = [u for u in units if u["label"] in adj]
    if r is None or not linked:
        return None
    ys = [u["cy"] for u in linked]
    mid = (min(ys) + max(ys)) / 2.0
    cand = (max(linked, key=lambda x: (x["cy"], -x["cx"])) if r["cy"] <= mid
            else min(linked, key=lambda x: (x["cy"], x["cx"])))
    return cand["label"] if cand["label"] != root else None


def find_root(units, adj, root_name=None):
    """返回 (根 label|None, 判定依据文字, evidence)。

    evidence ∈ {explicit, name-exact, name-substring, name-substring-ambiguous,
                geometry-only, none} —— 供上层决定「要不要为方向弃权」。
    判据优先级：显式指定 > 候选名精确 > 入口词子串 > 几何启发式 > 弃权。
    ★ 绝不在无依据时把几何猜测当成有依据的结论（第二轮守卫，修 T2）。
    """
    labels = [u["label"] for u in units]
    if root_name:
        for lb in labels:
            if lb == root_name:
                return lb, f"--root 显式指定（{root_name}）", "explicit"
        for lb in labels:
            if _norm_label(lb) == root_name.strip().lower():
                return lb, f"--root 显式指定（模糊匹配 -> {lb}）", "explicit"
        return None, f"--root 指定的 {root_name!r} 不在图中", "explicit"
    for lb in labels:
        base = _norm_label(lb)
        if base in ROOT_CANDIDATES:
            return lb, f"候选名匹配（{base}）", "name-exact"
    hits = entry_word_hits(units)
    if len(hits) == 1:
        return hits[0]["label"], "入口词子串匹配（唯一命中）", "name-substring"
    if len(hits) > 1:
        return (hits[0]["label"],
                f"入口词子串匹配（{len(hits)} 个命中，取最靠上）",
                "name-substring-ambiguous")
    linked = [u for u in units if u["label"] in adj]
    if linked:
        u = min(linked, key=lambda x: (x["cy"], x["cx"]))
        return u["label"], "启发式：最上方的有连线节点（无候选名与入口词命中）", "geometry-only"
    return None, "未确定（无候选名/入口词命中，且无任何有连线节点）", "none"


def infer_levels(units, adj, root):
    """沿边表从 root BFS 得 hop；返回 (levels, rho, n, gate, orientation, note)。"""
    hop = {root: 0}
    dq = deque([root])
    while dq:
        u = dq.popleft()
        for w in adj.get(u, ()):
            if w not in hop:
                hop[w] = hop[u] + 1
                dq.append(w)
    by = {u["label"]: u for u in units}
    reach = [lb for lb in hop if lb in by]

    rho, n = (None, 0)
    if len(reach) >= MIN_N:
        rho, n = spearman([hop[lb] for lb in reach], [by[lb]["cy"] for lb in reach])

    orientation = "n/a"
    if rho is not None:
        orientation = "top-down" if rho >= 0 else "bottom-up"
    a = abs(rho) if rho is not None else None
    if a is None:
        gate, note = "abstain", f"可达设备仅 {len(reach)} 个（<{MIN_N}），样本不足无法判定布局是否编码深度"
        conf = "abstain"
    elif a >= RHO_PASS:
        gate, note = "pass", f"|ρ|={a:.3f} ≥ {RHO_PASS}：布局确实编码深度（{orientation}）"
        conf = "high"
    elif a >= RHO_WARN:
        gate, note = "warn", f"|ρ|={a:.3f} ∈ [{RHO_WARN},{RHO_PASS})：部分可信，层级只作参考"
        conf = "medium"
    else:
        gate, note = "abstain", f"|ρ|={a:.3f} < {RHO_WARN}：★ 布局不编码深度，层级推断不可信（宁缺勿假）"
        conf = "abstain"

    levels = []
    for lb in reach:
        levels.append(dict(name=lb, hop=hop[lb], y=round(by[lb]["cy"], 1),
                           x=round(by[lb]["cx"], 1),
                           confidence=conf, basis="inferred"))
    levels.sort(key=lambda r: (r["hop"], r["y"], r["name"]))
    return levels, rho, n, gate, orientation, note


def rebuild_main_chain(units, adj, root, ytol=5.0, descending=False):
    """从 root 出发，每步选「y 上最接近的顺势下一跳」 —— 入网主链。

    ★ 为什么是贪心，不是最长路径
      ① 确定性：adj 是 set，迭代顺序受 PYTHONHASHSEED 影响。「最长路径 + 严格大于
         比较」在**等长候选**时保留"先遇到的" ⇒ 同一张图两次跑出不同主链
         （实测 v10：一次 ...→IPS/AV→…，一次 ...→SIEM→…）。贪心按 (y, x, name)
         取 min，与迭代顺序无关。
      ② 语义：最长路径会在**旁路设备**上与主干分叉 —— SIEM 是安全运营域的日志汇聚点，
         「边界防火墙→SIEM→上网行为管理」也构成一条等长链，被算法吃进主链。

    descending=True 用于 **bottom-up 布局**（根在下方）—— 此时顺势是 y 递减。
    实测：生产图垂直翻转后 orientation=bottom-up，不加这个开关主链会断在根节点。

    诚实边界：主链是**启发式**，不是唯一正解。实测两张图的核心段（Internet →
    边界安全设备 → 核心交换）与人眼读出的入网串行链一致；末端仍可能分叉到旁路设备。
    """
    by = {u["label"]: u for u in units}
    chain = [root]
    seen = {root}
    while True:
        cur = chain[-1]
        cands = [w for w in adj.get(cur, ())
                 if w in by and w not in seen
                 and ((by[w]["cy"] < by[cur]["cy"] - ytol) if descending
                      else (by[w]["cy"] > by[cur]["cy"] + ytol))]
        if not cands:
            break
        nxt = min(cands, key=lambda w: ((-by[w]["cy"] if descending else by[w]["cy"]),
                                        by[w]["cx"], w))
        chain.append(nxt)
        seen.add(nxt)
    return [dict(name=lb, y=round(by[lb]["cy"], 1)) for lb in chain]


def find_ha_pairs(units):
    """HA / 冗余单元。**两种画法都认** —— 实测两张图各用一种：

    ① 名字声明式（v10）：冗余写在**一个** cell 的名字里
       （"Anti-DDoS 清洗 ×2（HA）"、"核心交换机 ×2（堆叠 / HA）"、"边界防火墙 ×2（主/备）"）
    ② 同名双 cell 式（生产图）：两台设备各一个同名 cell、横向并排
       ★ 必须**恰好 2 个同名** —— 生产图有 6 个「接入用户」同名 cell，
         按 ">=2 两两配对" 会炸出十几对假 HA（同型号多台 != 双机冗余）。

    不用的判据：虚线。实测生产图 11 条 dashed 里只有 6 条两端同名 ⇒
    拿虚线当心跳标志会有 5/11 假阳性（已证伪）。

    返回 (declared, pairs)。
    """
    def base(lb):
        return re.sub(r"#\d+$", "", lb).strip()

    # 只取「有名字的顶点」：图标是图形、不是设备位。label 带 ≈ 前缀的是「挂到名字上的
    # 图标」，等于「(无名图标)」的是没挂上的图标 —— 两类都要排除，否则同一台设备的
    # 名字 cell 与图标 cell 基名相同，会被配成假 HA 对（实测生产图炸出 20+ 对）。
    named = [u for u in units
             if not u["label"].startswith("≈") and base(u["label"]) != _IMG_LABEL_FALLBACK]

    # 排除「说明文本」：面板里的说明句也含 "双机 / ×N" 字样 —— 实测 v10 的
    # "③ DMZ 前置 WAF 双机 + DMZ 内微隔离。" 被误判成设备。设备名不含句号，
    # 也不以 ①②③ 序号开头，这两条足以把说明句分开。
    def _is_note(lb):
        return "。" in lb or bool(re.match(r"^[①②③④⑤⑥⑦⑧⑨⑩]", lb.strip()))

    declared = [dict(base=base(u["label"]), name=u["label"],
                     how="名字声明冗余（×N / HA / 主备 / 堆叠）")
                for u in named
                if HA_NAME_RE.search(u["label"]) and not _is_note(u["label"])]

    by = defaultdict(list)
    for u in named:
        by[base(u["label"])].append(u)
    pairs = []
    for b, us in by.items():
        if len(us) != 2:
            continue
        a, c = us
        dx, dy = abs(a["cx"] - c["cx"]), abs(a["cy"] - c["cy"])
        if dy <= HA_DY and HA_DX_MIN <= dx <= HA_DX:
            pairs.append(dict(base=b, a=a["label"], b=c["label"],
                              dx=round(dx), dy=round(dy),
                              how="同名双 cell + 横向相邻"))
    pairs.sort(key=lambda p: (p["base"], p["dx"]))
    return declared, pairs


def analyze(src, root_name=None, legend=None):
    """返回布局语义推断结果 dict（不含 source，由调用方补）。"""
    cells = parse_cells(src)
    V = build_vertices(cells)
    title_ids, ztitle = zone_titles(V)
    units = build_units(V, exclude_ids=title_ids)
    edges, est = extract_edges(src, snap=units, legend=legend)
    adj = build_adj(edges)

    # 分区：复用 zone_ownership 的虚线框判据（两条链路口径一致）
    W, H = canvas_extent(V)
    zones = find_zones(V, W, H)

    def zone_of(cx, cy):
        best = None
        for z in zones:
            if z["x"] <= cx <= z["x"] + z["w"] and z["y"] <= cy <= z["y"] + z["h"]:
                area = z["w"] * z["h"]
                if best is None or area < best[0]:
                    best = (area, z)
        return best[1] if best else None

    by = {u["label"]: u for u in units}
    zrec = []
    for z in sorted(zones, key=lambda z: (z["y"], z["x"])):
        title = ztitle.get(z["id"]) or (z["val"] or "(未识别出标题)")
        devs = []
        for u in units:
            if zone_of(u["cx"], u["cy"]) is z:
                devs.append(u["label"])
        zrec.append(dict(title=title,
                         rect=[int(z["x"]), int(z["y"]),
                               int(z["x"] + z["w"]), int(z["y"] + z["h"])],
                         n_devices=len(devs),
                         devices=sorted(devs)))

    root, root_how, root_evidence = find_root(units, adj, root_name)
    guard = None
    if root is None:
        levels, rho, n, gate, orient, note = [], None, 0, "abstain", "n/a", root_how
        chain = []
    else:
        levels, rho, n, gate, orient, note = infer_levels(units, adj, root)

        # ★ 守卫 a：几何根（无名字依据）+ 另一端同样 |ρ| ≥ 0.80 ⇒ 方向客观不可判 ⇒ 弃权
        if root_evidence == "geometry-only":
            other = other_extreme(units, adj, root)
            if other:
                _, rho_o, _, _, _, _ = infer_levels(units, adj, other)
                if (rho is not None and rho_o is not None
                        and abs(rho) >= RHO_PASS and abs(rho_o) >= RHO_PASS):
                    guard = (f"★ 对称歧义：根 {root!r} 只有几何依据，而另一端 {other!r} "
                             f"同样 |ρ|={abs(rho_o):.3f} ≥ {RHO_PASS} ⇒ 方向客观不可判 ⇒ 弃权")
                    gate, orient, note = "abstain", "n/a", guard
                    for r in levels:
                        r["confidence"] = "abstain"

        # ★ 守卫 b：入口词多命中（已取最靠上者）⇒ 名字依据只有一半 ⇒ 门控封顶 warn
        elif root_evidence == "name-substring-ambiguous" and gate == "pass":
            gate = "warn"
            note += "；★ 入口词有多个命中、已取最靠上者 ⇒ 门控封顶 warn"

        # ★ 守卫触发（方向不可判）⇒ 不输出主链：方向本身是猜的，不把猜测写成结论。
        #   ⚠ 只认守卫，**不能**拿 `orient == "n/a"` 当条件 —— 那是"样本不足算不出 ρ"
        #     的另一种 n/a（G8 就是），此时主链仍有意义。实测：误用该条件会把 G8 的
        #     3 节点链误杀成空，被「预注册逐字段比对」抓出（见报告 M6）。
        chain = ([] if guard else
                 rebuild_main_chain(units, adj, root,
                                    descending=(orient == "bottom-up")))
        for r in levels:
            z = zone_of(by[r["name"]]["cx"], by[r["name"]]["cy"])
            r["zone"] = (ztitle.get(z["id"]) or z["val"]) if z else None

    ha_declared, ha_pairs = find_ha_pairs(units)

    return dict(
        root=dict(name=root, how=root_how, evidence=root_evidence, guard=guard),
        layout_quality=dict(rho=(round(rho, 4) if rho is not None else None),
                            n=n, gate=gate, orientation=orient, note=note,
                            pass_th=RHO_PASS, warn_th=RHO_WARN),
        levels=levels,
        main_chain=chain,
        zones=zrec,
        ha_declared=ha_declared,
        ha_pairs=ha_pairs,
        stats=dict(units=len(units), titled_excluded=len(title_ids),
                   zones=len(zones), edges=len(edges),
                   reachable=len(levels),
                   edges_abstain_direction=est["abstain_direction"],
                   edges_abstain_kind=est["abstain_kind"]),
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="布局语义推断（推断，不是读取）")
    ap.add_argument("src", help=".drawio 源文件")
    ap.add_argument("--json", help="把结果写到此 JSON")
    ap.add_argument("--root", help="显式指定根节点名（外部图入口不叫 Internet 时用）")
    args = ap.parse_args()

    r = analyze(args.src, root_name=args.root)
    q = r["layout_quality"]
    print(f"{Path(args.src).name}")
    print(f"  根节点：{r['root']['name']!r}  依据：{r['root']['how']}"
          f"  [evidence={r['root']['evidence']}]")
    print(f"  布局质量：ρ={q['rho']}  n={q['n']}  门控={q['gate'].upper()}  "
          f"取向={q['orientation']}")
    print(f"           {q['note']}")
    print(f"  单元 {r['stats']['units']} 个（剔掉分区标题 {r['stats']['titled_excluded']} 个）"
          f" | 分区 {r['stats']['zones']} 个 | 边 {r['stats']['edges']} 条")
    print("\n=== 推断层级（basis=inferred）===")
    for lv in r["levels"]:
        print(f"  hop={lv['hop']:<2} y={lv['y']:>7.1f}  {lv['name'][:26]:<26}"
              f" [{lv['zone'] or '-'}] {lv['confidence']}")
    if r["main_chain"]:
        print("\n=== 重建主干链（从根起、y 单调下行）===")
        print("  " + " → ".join(f"{c['name']}(y={c['y']:.0f})" for c in r["main_chain"]))
    print("\n=== HA / 冗余单元 ===")
    print(f"  ① 名字声明式（{len(r['ha_declared'])} 个）：")
    for d in r["ha_declared"]:
        print(f"     {d['name'][:44]}")
    print(f"  ② 同名双 cell + 横向相邻（{len(r['ha_pairs'])} 对）：")
    for p in r["ha_pairs"]:
        print(f"     {p['base']:<14} {p['a']} <-> {p['b']}  dx={p['dx']} dy={p['dy']}")
    print("\n=== 分区 ===")
    for z in r["zones"]:
        print(f"  【{z['title']}】rect={z['rect']} 设备 {z['n_devices']} 个")

    if args.json:
        out = dict(source=str(args.src), **r)
        Path(args.json).write_text(
            json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n已写入 {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
