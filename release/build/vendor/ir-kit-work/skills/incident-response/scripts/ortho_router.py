# -*- coding: utf-8 -*-
"""正交避障路由器 —— 给拓扑图的连线算出「不压节点、少压分区框」的折线路径。

核心思路（A* on grid）：
  1. 网格化画布（GRID 像素/格），节点矩形膨胀 PAD 后作为**硬障碍**（不可通行）；
  2. 每条边按「端口候选组合」各寻一次路，取代价最低者；
  3. 代价 = 基础步长 + 转弯罚分 + 分区边框罚分（沿线走 ≫ 垂直穿越）
           + 分区标题带罚分 + 已被其它连线占用罚分（让线自动散开）；
  4. 路径简化：只保留拐点，输出正交折线；
  5. 路由顺序按「跨域跨度」从长到短——长线先占通道，短线补缝。

坐标系与世界坐标一致（像素），所有网格点 snap 到 GRID 倍数；
端口点的**约束轴**（贴节点那一维）保留精确值，**自由轴** snap，保证首末段仍正交。
"""
import heapq
import math

GRID = 8        # 网格步长（px）
PAD = 9         # 节点障碍膨胀
TURN = 52       # 每个转弯的附加代价（≈6.5 格直行）
CROSS = 10      # 垂直穿越分区边框的代价（穿越是常态，轻罚）
ALONG = 55      # 沿着分区边框平行走（「蹭框」）—— 罚但要低于绕大圈的成本
TITLEP = 110    # 穿越分区标题带（每格）代价 —— 标题最显眼，重罚
CROWD = 130     # 走其它连线已占用格（每格）代价 —— 与长度同量级才压得住共线
ZONEP = 8      # A/B 标定：总长最短（穿无关域）
ZONEP_BIZ = 26  # 业务域（web/dc/cloud）穿越罚分：明显高于 ZONEP，
                # 逼业务流量线走 ③④⑤ 之间的 56px 通道而不是穿区内部
BIZ_ZONES = {"web", "dc", "cloud"}
MAXEX = 260000  # A* 单次扩展上限，防爆
HUG_TOL = 12.0   # 「贴边滑行」判定：线段与外人节点边框平行且近于该值 → 直达阶段否决
EP_SEP = 12.0    # 同侧两个进入点的最小间距（非槽位进入点也要守这条）

DIRS = ((1, 0), (0, 1), (-1, 0), (0, -1))


# ══════════════════════ 端口 ══════════════════════
def port_pt(n, side):
    x0, y0 = n["x"], n["y"]
    x1, y1 = x0 + n["w"], y0 + n["h"]
    cx, cy = (x0 + x1) / 2.0, (y0 + y1) / 2.0
    return {"t": (cx, y0), "b": (cx, y1), "l": (x0, cy), "r": (x1, cy)}[side]


ANCH_MARGIN = 14   # 锚点距节点边角的最小距离（避免贴边，端口立柱有地方拐）
ANCH_STEP = 16     # 相邻锚点间距（2 个网格，箭头宽 10px 也放得下）


def side_span(n, side, zmap=None):
    """该侧可用于排锚点的自由轴区间 [lo, hi]（世界坐标）。

    顶侧额外避开所属分区的标题带：锚点立柱长 PAD+GRID，若落在标题文字x区间内，
    A* 每上一格都要付 TITLEP —— 实测正是它把 ①→② 的流量全逼到右侧单端口，
    造成 36px 走廊里叠 5 条线。把锚点让到标题右外侧，顶侧立刻变成廉价入口。
    """
    if side in ("t", "b"):
        lo, hi = n["x"] + ANCH_MARGIN, n["x"] + n["w"] - ANCH_MARGIN
        if side == "t" and zmap:
            z = zmap.get(n.get("zone"))
            if z is not None:
                _bx0, _by0, bx1, by1 = title_band(z)
                if n["y"] - (PAD + GRID) <= by1:
                    lo = max(lo, bx1 + GRID)
        c = n["x"] + n["w"] / 2.0
    else:
        lo, hi = n["y"] + ANCH_MARGIN, n["y"] + n["h"] - ANCH_MARGIN
        c = n["y"] + n["h"] / 2.0
    if hi - lo < GRID:
        return c, c          # 侧太窄：退回中点（接受与同侧其它线共线）
    return lo, hi


def anchor_lattice(n, side, zmap=None):
    """该侧全部可用槽位（自由轴坐标）：从中心交替向两侧、间距 ANCH_STEP。

    返回列表按「先中心、再左右交替」排列，第 k 条线取第 k 个槽位，天然互不重复；
    槽位用完就退回中心（此时该侧确实挤不下更多线，只能接受共线）。
    """
    lo, hi = side_span(n, side, zmap)
    c = round(((lo + hi) / 2.0) / GRID) * GRID
    if hi <= lo:
        return [lo]
    out, k = [c], 1
    while k <= 64:
        got = False
        for sgn in (1, -1):
            v = round((c + sgn * k * ANCH_STEP) / GRID) * GRID
            if lo - 0.01 <= v <= hi + 0.01:
                out.append(v)
                got = True
        if not got:
            break
        k += 1
    seen, res = set(), []
    for v in out:
        if v not in seen:
            seen.add(v)
            res.append(v)
    return res


def anchor_pt(n, side, idx, zmap=None):
    """第 idx 条线的锚点世界坐标（idx 超出槽位数则退回中心）。"""
    lat = anchor_lattice(n, side, zmap)
    c = lat[idx] if idx < len(lat) else lat[0]
    if side == "t":
        return (c, n["y"])
    if side == "b":
        return (c, n["y"] + n["h"])
    if side == "l":
        return (n["x"], c)
    return (n["x"] + n["w"], c)


def shift_anchor(n, side, cur, delta, zmap=None):
    """把锚点沿槽位格平移 delta 格；越界返回 None。cur 是节点边上的锚点坐标。"""
    lat = anchor_lattice(n, side, zmap)
    free = cur[0] if side in ("t", "b") else cur[1]
    if free not in lat:
        return None
    k = lat.index(free) + delta
    if not (0 <= k < len(lat)):
        return None
    c = lat[k]
    if side == "t":
        return (c, n["y"])
    if side == "b":
        return (c, n["y"] + n["h"])
    if side == "l":
        return (n["x"], c)
    return (n["x"] + n["w"], c)


def cands(a, b, sa=None, ta=None):
    """返回候选 (side_a, side_b) 组合列表，最可能的排前面。"""
    ax, ay = a["x"] + a["w"] / 2.0, a["y"] + a["h"] / 2.0
    bx, by = b["x"] + b["w"] / 2.0, b["y"] + b["h"] / 2.0
    dx, dy = bx - ax, by - ay
    if sa and ta:
        return [(sa, ta)]
    H = ("l" if dx < 0 else "r", "r" if dx < 0 else "l")
    V = ("t" if dy < 0 else "b", "b" if dy < 0 else "t")
    primary = H if abs(dx) >= abs(dy) else V
    other = V if primary is H else H
    combos = [primary, other, (primary[0], other[1]), (other[0], primary[1])]
    out, seen = [], set()
    for s0, s1 in combos:
        if (s0, s1) in seen:
            continue
        seen.add((s0, s1))
        out.append((s0, s1))
    return out[:3]


def _port_aligned(p, side, grid, pad, blocked=None):
    """返回 (p_edge, p_grid)：p_edge 是紧贴节点边、自由轴已 snap 的点；
    p_grid 是向外推出障碍区后的网格点。两点之间必然是正交段。

    ★ 外推距离自适应（2026-09-21）：原口径固定 pad+grid=17px，遇到 25px 窄缝时
      推出格会落进**邻居节点**的膨胀区（A* 起点被迫挪到旁边一格 → 8px 横向小拐）。
      现在按「原口径 → 更远 → 贴边逐格外推」的顺序取第一个空闲格，
      **横向坐标一律不动** —— 那才是小拐的根因。
    """
    x, y = p
    if side in ("t", "b"):
        sx = round(x / grid) * grid
        pe = (sx, y)
        sgn = -1 if side == "t" else 1
    else:
        sy = round(y / grid) * grid
        pe = (x, sy)
        sgn = -1 if side == "l" else 1
    offs = [pad + grid * k for k in range(1, 4)] + [pad + d for d in range(1, grid + 1)]
    pg = None
    for off in offs:
        if side in ("t", "b"):
            cand = (sx, round((y + sgn * off) / grid) * grid)
        else:
            cand = (round((x + sgn * off) / grid) * grid, sy)
        if blocked is None or (int(round(cand[0] / grid)), int(round(cand[1] / grid))) not in blocked:
            pg = cand
            break
    if pg is None:
        off = pad + grid
        if side in ("t", "b"):
            pg = (sx, round((y + sgn * off) / grid) * grid)
        else:
            pg = (round((x + sgn * off) / grid) * grid, sy)
    return pe, pg


# ══════════════════════ 障碍 / 罚分预计算 ══════════════════════
def build_obstacles(nodes, grid, pad):
    """返回 {(i,j), ...} 硬障碍格集合。

    判据用**格中心**是否落在膨胀矩形内 —— 若用「格子范围与矩形有交集」，
    网格对齐误差会把紧贴障碍的端点格也误判为障碍（实测踩过：端口推出点
    (504,88) 与节点膨胀边界 511 同格，导致该候选直接判失败、被迫兜底 L 形）。
    """
    blocked = set()
    h = grid / 2.0
    for n in nodes:
        x0, y0 = n["x"] - pad, n["y"] - pad
        x1, y1 = n["x"] + n["w"] + pad, n["y"] + n["h"] + pad
        i0 = int(math.ceil((x0 - h) / grid))
        i1 = int(math.floor((x1 - h) / grid))
        j0 = int(math.ceil((y0 - h) / grid))
        j1 = int(math.floor((y1 - h) / grid))
        for i in range(i0, i1 + 1):
            for j in range(j0, j1 + 1):
                blocked.add((i, j))
    return blocked


def nearest_free(s, blocked, gw, gh, maxr=6):
    """s 若在障碍内，螺旋向外找最近空闲格；找不到返回 None。"""
    if s not in blocked and 0 <= s[0] < gw and 0 <= s[1] < gh:
        return s
    for r in range(1, maxr + 1):
        for di in range(-r, r + 1):
            for dj in range(-r, r + 1):
                if max(abs(di), abs(dj)) != r:
                    continue
                c = (s[0] + di, s[1] + dj)
                if 0 <= c[0] < gw and 0 <= c[1] < gh and c not in blocked:
                    return c
    return None


TITLE_PADX = 14      # 标题距分区左边距
TITLE_H = 26         # 标题带高度
TITLE_EXTRA = 16     # 文字右侧留白


def title_band(z):
    """分区标题带矩形 (x0, y0, x1, y1) —— 全工程唯一真源。

    只覆盖「标题文字实际占的宽度」：标题只占分区左上角一小块，
    若按整个分区宽铺满，纵向穿过分区右侧会被误判为压标题而重罚
    （实测：接入区被误罚 -> 长线宁可绕到图的左边缘，单条 1259px）。
    """
    tw = sum(15 if ord(ch) > 0x2E80 else 9 for ch in z.get("title", ""))
    x0, y0 = z["x"], z["y"]
    x1, y1 = x0 + z["w"], y0 + z["h"]
    return (x0, y0, min(x1, x0 + TITLE_PADX + tw + TITLE_EXTRA), min(y1, y0 + TITLE_H))


def seg_hits_rect(a, b, r):
    """轴对齐线段 a→b 是否与矩形 r 相交。返回 (bool, 命中处 x 区间)。"""
    x0, y0, x1, y1 = r
    ax, ay = a
    bx, by = b
    if abs(ay - by) < 0.01:                       # 水平段
        if not (y0 <= ay <= y1):
            return False, None
        lo, hi = min(ax, bx), max(ax, bx)
        if hi < x0 or lo > x1:
            return False, None
        return True, (max(lo, x0), min(hi, x1))
    if abs(ax - bx) < 0.01:                       # 垂直段
        if not (x0 <= ax <= x1):
            return False, None
        lo, hi = min(ay, by), max(ay, by)
        if hi < y0 or lo > y1:
            return False, None
        return True, (ax, ax)
    return False, None


def build_zone_cost(zones, grid, tol=4.0):
    """返回 (vertical, horizontal, title, inside)。

    inside: {(i,j): zone_key} —— 格落在哪个分区内部，用于「穿无关域」罚分。
    """
    vertical, horizontal, title = set(), set(), set()
    inside = {}
    for z in zones:
        x0, y0 = z["x"], z["y"]
        x1, y1 = x0 + z["w"], y0 + z["h"]
        i0, i1 = int((x0 - tol) // grid) - 1, int((x1 + tol) // grid) + 1
        j0, j1 = int((y0 - tol) // grid) - 1, int((y1 + tol) // grid) + 1
        for i in range(i0, i1 + 1):
            x = i * grid
            if abs(x - x0) <= tol or abs(x - x1) <= tol:
                for j in range(j0, j1 + 1):
                    y = j * grid
                    if y0 - tol <= y <= y1 + tol:
                        vertical.add((i, j))
        for j in range(j0, j1 + 1):
            y = j * grid
            if abs(y - y0) <= tol or abs(y - y1) <= tol:
                for i in range(i0, i1 + 1):
                    x = i * grid
                    if x0 - tol <= x <= x1 + tol:
                        horizontal.add((i, j))
        bx0, by0, bx1, by1 = title_band(z)
        for i in range(int(bx0 // grid), int(bx1 // grid) + 1):
            for j in range(int(by0 // grid), int(by1 // grid) + 1):
                title.add((i, j))
        for i in range(int(x0 // grid), int(x1 // grid) + 1):
            for j in range(int(y0 // grid), int(y1 // grid) + 1):
                inside[(i, j)] = z["key"]
    return vertical, horizontal, title, inside


def move_pen(i, j, di, dj, vertical, horizontal, title, inside=None, allowed=None):
    p = 0
    if (i, j) in title:
        p += TITLEP
    if (i, j) in vertical:
        p += ALONG if dj == 0 else CROSS
    if (i, j) in horizontal:
        p += ALONG if di == 0 else CROSS
    if inside is not None and allowed is not None:
        zk = inside.get((i, j))
        if zk is not None and zk not in allowed:
            p += ZONEP_BIZ if zk in BIZ_ZONES else ZONEP
    return p


# ══════════════════════ A* ══════════════════════
def astar(s0, s1, gw, gh, blocked, vertical, horizontal, title, occupied, grid,
          inside=None, allowed=None, banned=None):
    """s0/s1 是网格坐标 (i,j)。返回网格点列表 [(i,j)...] 或 None。

    banned：额外禁行格（收尾消共线修复轮用）。s0/s1 自身不受限，
    否则端点恰好落在禁行格上会直接无解。
    """
    if s0 == s1:
        return [s0]
    s0 = nearest_free(s0, blocked, gw, gh)
    s1 = nearest_free(s1, blocked, gw, gh)
    if s0 is None or s1 is None:
        return None
    if s0 == s1:
        return [s0]
    h = lambda i, j: (abs(i - s1[0]) + abs(j - s1[1])) * grid
    start = (s0[0], s0[1], 4)
    g = {start: 0}
    prev = {}
    pq = [(h(*s0), 0, s0[0], s0[1], 4)]
    seen_best = {}
    ex = 0
    goal = None
    while pq:
        f, gc, i, j, d = heapq.heappop(pq)
        key = (i, j, d)
        if seen_best.get(key, 1 << 60) < gc:
            continue
        seen_best[key] = gc
        ex += 1
        if ex > MAXEX:
            return None
        if (i, j) == s1:
            goal = key
            break
        for nd in range(4):
            di, dj = DIRS[nd]
            ni, nj = i + di, j + dj
            if not (0 <= ni < gw and 0 <= nj < gh):
                continue
            if (ni, nj) in blocked:
                continue
            if banned and (ni, nj) in banned:
                continue
            c = grid
            if d != 4 and d != nd:
                c += TURN
            c += move_pen(ni, nj, di, dj, vertical, horizontal, title, inside, allowed)
            if (ni, nj) in occupied:
                c += CROWD
            ng = gc + c
            nk = (ni, nj, nd)
            if seen_best.get(nk, 1 << 60) <= ng:
                continue
            seen_best[nk] = ng
            prev[nk] = key
            heapq.heappush(pq, (ng + h(ni, nj), ng, ni, nj, nd))
    if goal is None:
        return None
    path, k = [], goal
    while k in prev:
        path.append((k[0], k[1]))
        k = prev[k]
    path.append((k[0], k[1]))
    path.reverse()
    return path


# ══════════════════════ 折线工具 ══════════════════════
def simplify(pts):
    """去掉重复点与共线中间点，返回拐点序列。"""
    out = []
    for p in pts:
        if out and abs(p[0] - out[-1][0]) < .01 and abs(p[1] - out[-1][1]) < .01:
            continue
        out.append(p)
    if len(out) < 3:
        return out
    res = [out[0]]
    for k in range(1, len(out) - 1):
        ax, ay = res[-1]
        bx, by = out[k]
        cx, cy = out[k + 1]
        if abs((bx - ax) * (cy - by) - (by - ay) * (cx - bx)) < 1e-6:
            continue
        res.append(out[k])
    res.append(out[-1])
    return res


def seg_overlap_len(a, b, tol=0.6):
    """两条轴对齐线段的**共线重叠**长度（0 = 不共线或无重叠）。"""
    (ax0, ay0), (ax1, ay1) = a
    (bx0, by0), (bx1, by1) = b
    a_h = abs(ay0 - ay1) < 1e-6
    b_h = abs(by0 - by1) < 1e-6
    if a_h and b_h:
        if abs(ay0 - by0) > tol:
            return 0.0
        lo = max(min(ax0, ax1), min(bx0, bx1))
        hi = min(max(ax0, ax1), max(bx0, bx1))
        return max(0.0, hi - lo)
    if (not a_h) and (not b_h):
        if abs(ax0 - bx0) > tol:
            return 0.0
        lo = max(min(ay0, ay1), min(by0, by1))
        hi = min(max(ay0, ay1), max(by0, by1))
        return max(0.0, hi - lo)
    return 0.0


def seg_overlap_cells(a, b, grid, tol=0.6):
    """共线重叠段的网格集合（供禁行用）。"""
    (ax0, ay0), (ax1, ay1) = a
    (bx0, by0), (bx1, by1) = b
    a_h = abs(ay0 - ay1) < 1e-6
    b_h = abs(by0 - by1) < 1e-6
    out = set()
    if a_h and b_h:
        if abs(ay0 - by0) > tol:
            return out
        lo = max(min(ax0, ax1), min(bx0, bx1))
        hi = min(max(ax0, ax1), max(bx0, bx1))
        if hi - lo <= 0:
            return out
        j = int(round(ay0 / grid))
        for i in range(int(math.ceil(lo / grid)), int(math.floor(hi / grid)) + 1):
            out.add((i, j))
    elif (not a_h) and (not b_h):
        if abs(ax0 - bx0) > tol:
            return out
        lo = max(min(ay0, ay1), min(by0, by1))
        hi = min(max(ay0, ay1), max(by0, by1))
        if hi - lo <= 0:
            return out
        i = int(round(ax0 / grid))
        for j in range(int(math.ceil(lo / grid)), int(math.floor(hi / grid)) + 1):
            out.add((i, j))
    return out


def line_cells(p, q, grid):
    """折线段覆盖的格集合（用于占用统计）。"""
    x0, y0 = p
    x1, y1 = q
    out = []
    if abs(y1 - y0) < 1e-6:
        i0, i1 = int(round(min(x0, x1) / grid)), int(round(max(x0, x1) / grid))
        j = int(round(y0 / grid))
        out = [(i, j) for i in range(i0, i1 + 1)]
    else:
        j0, j1 = int(round(min(y0, y1) / grid)), int(round(max(y0, y1) / grid))
        i = int(round(x0 / grid))
        out = [(i, j) for j in range(j0, j1 + 1)]
    return out


def seg_hits_node(p, q, n, pad=0.0):
    """线段 p->q（正交）是否与节点矩形相交（含 pad 膨胀）。"""
    x0, y0 = n["x"] - pad, n["y"] - pad
    x1, y1 = n["x"] + n["w"] + pad, n["y"] + n["h"] + pad
    ax, ay = min(p[0], q[0]), min(p[1], q[1])
    bx, by = max(p[0], q[0]), max(p[1], q[1])
    return not (bx <= x0 or ax >= x1 or by <= y0 or ay >= y1)


# ══════════════════════ 主入口 ══════════════════════
def route_edges(zones, nodes, edges, width, height, grid=GRID, pad=PAD, verbose=False):
    """就地写入每条 edge 的 pts（正交折线拐点）与锚点 (a_pt/b_pt)。返回统计 dict。

    三步：① 按跨度从长到短逐条寻路（端口多锚点 → 同侧多条线各占一个槽位）；
          ② 提交占用格；③ 收尾消共线修复轮（残余 1~2 格共线自动让开）。
    """
    gw = int(width // grid) + 3
    gh = int(height // grid) + 3
    blocked = build_obstacles(nodes, grid, pad)
    vertical, horizontal, title, inside = build_zone_cost(zones, grid)
    by_id = {n["id"]: n for n in nodes}
    zmap = {z["key"]: z for z in zones}

    def span(e):
        a, b = by_id[e["src"]], by_id[e["tgt"]]
        ax, ay = a["x"] + a["w"] / 2, a["y"] + a["h"] / 2
        bx, by = b["x"] + b["w"] / 2, b["y"] + b["h"] / 2
        d = abs(bx - ax) + abs(by - ay)
        return d + (400 if a.get("zone") != b.get("zone") else 0)

    order = sorted(range(len(edges)), key=lambda k: -span(edges[k]))
    taken = {}                      # (node_id, side) -> 已占用槽位数（= 下一个槽位序号）
    occupied = set()
    bands = [title_band(z) for z in zones]
    done = []                       # 已提交路径（直达阶段查共线重叠用）
    used_ep = {}                    # (node_id, side) -> [自由轴坐标]，防同侧箭头叠在一起
    stats = dict(total=len(edges), failed=0, turned=0, cross_zone=0, anchors=0, repaired=0)

    def anchors_of(n, side):
        return anchor_pt(n, side, taken.get((n["id"], side), 0), zmap)

    def best_path(a, b, e, banned=None, fixed=None, over=None):
        """在候选侧向里选一条代价最小的正交路径；返回 (cost, pts, sa, sb, pea, peb)。

        fixed=(sa,sb) 固定侧向；over=(pa,pb) 固定锚点（修复轮挪槽位时用）。
        """
        pairs = [fixed] if fixed else cands(a, b, e.get("sa"), e.get("ta"))
        # ★ 槽位偏移：主槽位的"推出格"若被别的节点膨胀区吃掉（25px 窄走廊常见），
        #   6 格搜索半径内找不到空闲格 → astar 返回 None → 老代码**直接退回不看障碍的
        #   L 形兜底**（实测把线笔直穿过 API 网关）。这里依次多试几个槽位；
        #   一旦试到"两端推出格本来就空闲"的干净解就不再往后试（不影响常态耗时）。
        deltas = [(0, 0)] if (fixed or over) else             [(0, 0), (1, 0), (0, 1), (1, 1), (2, 0), (0, 2), (2, 1), (1, 2)]
        best = None
        best_clean = False

        # ─────── 直达阶段：直线 / 一折 先试（2026-09-21）────────
        # 手绘原图 1.08 段/边，靠的就是「能直就直」。这里在 A* 之前先把
        # 「同轴对齐 → 一根直线」「拐一次 → L 形」两种形态算出来，用与 A*
        # 同一套代价比较；过关就完全不让 A* 绕。
        def _cost(pts):
            c = 0.0
            for k in range(len(pts) - 1):
                p, q = pts[k], pts[k + 1]
                c += abs(q[0] - p[0]) + abs(q[1] - p[1])
                for (ci, cj) in line_cells(p, q, grid):
                    if (ci, cj) in vertical or (ci, cj) in horizontal:
                        c += CROSS
                    if (ci, cj) in title:
                        c += TITLEP
            for k in range(1, len(pts) - 1):
                c += TURN
            return c

        def _hug(p, q):
            """线段是否平行贴住某个节点边框（< HUG_TOL）走 —— 观感像「线粘在盒子上」。"""
            v = abs(p[0] - q[0]) < 0.01
            for n in nodes:
                if v:
                    if max(p[1], q[1]) < n["y"] - HUG_TOL or min(p[1], q[1]) > n["y"] + n["h"] + HUG_TOL:
                        continue
                    for bx in (n["x"], n["x"] + n["w"]):
                        if abs(p[0] - bx) < HUG_TOL:
                            return True
                else:
                    if max(p[0], q[0]) < n["x"] - HUG_TOL or min(p[0], q[0]) > n["x"] + n["w"] + HUG_TOL:
                        continue
                    for by in (n["y"], n["y"] + n["h"]):
                        if abs(p[1] - by) < HUG_TOL:
                            return True
            return False

        def _direct_ok(pts):
            for k in range(len(pts) - 1):
                p, q = pts[k], pts[k + 1]
                if abs(p[0] - q[0]) > 0.01 and abs(p[1] - q[1]) > 0.01:
                    return False
                if abs(p[0] - q[0]) + abs(p[1] - q[1]) < 1.0:
                    return False
                for n in nodes:
                    if n["id"] in (a["id"], b["id"]):
                        continue
                    if seg_hits_node(p, q, n, pad):
                        return False
                for r in bands:
                    if seg_hits_rect(p, q, r)[0]:
                        return False
                for ep in done:
                    for k2 in range(len(ep) - 1):
                        if seg_overlap_len((p, q), (ep[k2], ep[k2 + 1])) > 0.5:
                            return False
                if _hug(p, q):
                    return False
            return True

        def _free_ep(nid, side, coord):
            for u in used_ep.get((nid, side), ()):
                if abs(u - coord) < EP_SEP:
                    return False
            return True

        def _mk(side, node, f):
            if side in ("t", "b"):
                return (f, node["y"] if side == "t" else node["y"] + node["h"])
            return (node["x"] if side == "l" else node["x"] + node["w"], f)

        best_direct = None
        if not (fixed or over):
            # 直达阶段允许换侧：提示的 (sa,ta) 只约束 A*，直线/一折若在别的侧向
            # 上成立就择优（手绘原图也是「哪边近走哪边」）。A* 仍只跑提示侧向，
            # 所以寻路次数不变。
            d_pairs = list(pairs)
            hsa, hsb = e.get("sa"), e.get("ta")
            # ★ force_side=True 时不做穷举：sa/ta 就是硬约束（2026-09-21）。
            #   场景：多条线汇聚同一节点，必须靠「分侧进入」才能散开；
            #   若仍穷举，竖落顶部最短会永远压过提示 ⇒ 全挤一条走廊成梳齿。
            if hsa and hsb and not e.get("force_side"):
                for t1 in ("t", "b", "l", "r"):
                    for t2 in ("t", "b", "l", "r"):
                        if (t1, t2) != (hsa, hsb):
                            d_pairs.append((t1, t2))
            for sa, sb in d_pairs:
                la = anchor_lattice(a, sa, zmap)
                lb = anchor_lattice(b, sb, zmap)
                ka0 = taken.get((a["id"], sa), 0)
                kb0 = taken.get((b["id"], sb), 0)
                fa = la[min(ka0, len(la) - 1)]
                fb = lb[min(kb0, len(lb) - 1)]
                a_lo, a_hi = side_span(a, sa, zmap)
                b_lo, b_hi = side_span(b, sb, zmap)
                combos = [(fa, fb)]
                # ★ 「交集直连」候选：两端同侧（t/b 或 l/r）时，把两侧**可用范围的交集**
                #   算出来，在交集内取点 → 两端同轴 = 一根直线（手绘原图 80% 短支线即此形态）。
                #   必须排在 combos 最前：同价时优先取"一根直线"的形态。
                if sa in ("t", "b") and sb in ("t", "b"):
                    _lo, _hi = max(a_lo, b_lo), min(a_hi, b_hi)
                    if _hi - _lo >= 8:
                        for _f in (0.5, 0.25, 0.75):
                            _v = round((_lo + (_hi - _lo) * _f) / grid) * grid
                            if (_free_ep(a["id"], sa, _v) and _free_ep(b["id"], sb, _v)
                                    and (_v, _v) not in combos):
                                combos.insert(0, (_v, _v))
                elif sa in ("l", "r") and sb in ("l", "r"):
                    _lo, _hi = max(a_lo, b_lo), min(a_hi, b_hi)
                    if _hi - _lo >= 8:
                        for _f in (0.5, 0.25, 0.75):
                            _v = round((_lo + (_hi - _lo) * _f) / grid) * grid
                            if (_free_ep(a["id"], sa, _v) and _free_ep(b["id"], sb, _v)
                                    and (_v, _v) not in combos):
                                combos.insert(0, (_v, _v))
                if sa in ("t", "b") and sb in ("t", "b"):
                    v = round(min(max(fa, b_lo), b_hi) / grid) * grid
                    if _free_ep(b["id"], sb, v):
                        combos.append((fa, v))
                    v = round(min(max(fb, a_lo), a_hi) / grid) * grid
                    if _free_ep(a["id"], sa, v):
                        combos.append((v, fb))
                elif sa in ("l", "r") and sb in ("l", "r"):
                    v = round(min(max(fa, b_lo), b_hi) / grid) * grid
                    if _free_ep(b["id"], sb, v):
                        combos.append((fa, v))
                    v = round(min(max(fb, a_lo), a_hi) / grid) * grid
                    if _free_ep(a["id"], sa, v):
                        combos.append((v, fb))
                for (faa, fbb) in combos:
                    pea2, peb2 = _mk(sa, a, faa), _mk(sb, b, fbb)
                    if abs(pea2[0] - peb2[0]) < 0.01 or abs(pea2[1] - peb2[1]) < 0.01:
                        vs = [[pea2, peb2]]
                    else:
                        vs = [[pea2, (peb2[0], pea2[1]), peb2],
                              [pea2, (pea2[0], peb2[1]), peb2]]
                    for pts2 in vs:
                        pts2 = simplify(pts2)
                        if len(pts2) < 2 or not _direct_ok(pts2):
                            continue
                        c2 = _cost(pts2)
                        if best_direct is None or c2 < best_direct[0] - 1e-6:
                            best_direct = (c2, pts2, sa, sb, pea2, peb2, 0, 0)
        for sa, sb in pairs:
            for da, db in deltas:
                ka = taken.get((a["id"], sa), 0) + da
                kb = taken.get((b["id"], sb), 0) + db
                pa = over[0] if over else (e["a_pt"] if fixed else anchor_pt(a, sa, ka, zmap))
                pb = over[1] if over else (e["b_pt"] if fixed else anchor_pt(b, sb, kb, zmap))
                pea, pga = _port_aligned(pa, sa, grid, pad, blocked)
                peb, pgb = _port_aligned(pb, sb, grid, pad, blocked)
                s0 = (int(round(pga[0] / grid)), int(round(pga[1] / grid)))
                s1 = (int(round(pgb[0] / grid)), int(round(pgb[1] / grid)))
                clean = (s0 not in blocked) and (s1 not in blocked)
                allowed = {a.get("zone"), b.get("zone")}
                cells = astar(s0, s1, gw, gh, blocked, vertical, horizontal, title,
                              occupied, grid, inside, allowed, banned)
                if not cells:
                    continue
                pts = [pea, (cells[0][0] * grid, cells[0][1] * grid)]
                pts += [(c[0] * grid, c[1] * grid) for c in cells[1:]]
                pts.append(peb)
                pts = simplify(pts)
                cost = 0.0
                for k in range(len(pts) - 1):
                    p, q = pts[k], pts[k + 1]
                    cost += abs(q[0] - p[0]) + abs(q[1] - p[1])
                    for (ci, cj) in line_cells(p, q, grid):
                        if (ci, cj) in vertical or (ci, cj) in horizontal:
                            cost += CROSS
                        if (ci, cj) in title:
                            cost += TITLEP
                for k in range(1, len(pts) - 1):
                    cost += TURN
                cost += (da + db) * 8          # 同价时偏好靠前槽位
                if best is None or cost < best[0]:
                    best = (cost, pts, sa, sb, pea, peb, da, db)
                    best_clean = clean
                if clean:
                    break
            if best and best_clean:
                break
        if best is None:
            return best_direct
        if best_direct is not None and best_direct[0] < best[0] - 1e-6:
            return best_direct
        return best

    for idx in order:
        e = edges[idx]
        a, b = by_id[e["src"]], by_id[e["tgt"]]
        best = best_path(a, b, e)
        if best is None:
            pa, pb = anchors_of(a, "b"), anchors_of(b, "t")
            pea, pga = _port_aligned(pa, "b", grid, pad, blocked)
            peb, pgb = _port_aligned(pb, "t", grid, pad, blocked)
            best = (0, simplify([pea, (pea[0], pgb[1]), peb]), "b", "t", pea, peb, 0, 0)
            stats["failed"] += 1
        _c, pts, sa, sb, pea, peb, _da, _db = best
        e["pts"] = pts
        e["a_pt"], e["b_pt"] = pea, peb
        e["_sides"] = (sa, sb)
        for nd, sd, dd in ((a, sa, _da), (b, sb, _db)):   # 提交槽位占用（含偏移）
            k = (nd["id"], sd)
            taken[k] = max(taken.get(k, 0) + 1, dd + 1)
        done.append(pts)
        used_ep.setdefault((a["id"], sa), []).append(pea[0] if sa in ("t", "b") else pea[1])
        used_ep.setdefault((b["id"], sb), []).append(peb[0] if sb in ("t", "b") else peb[1])
        if len(pts) > 3:
            stats["turned"] += 1
        for k in range(len(pts) - 1):
            for c in line_cells(pts[k], pts[k + 1], grid):
                occupied.add(c)

    # ---- 收尾：消共线修复轮 ----
    def segs_of(pts):
        return [(pts[k], pts[k + 1]) for k in range(len(pts) - 1)]

    def ovl_with(idx, pts):
        """该路径与其它所有已定路径的共线重叠总量。"""
        tot = 0.0
        for j, ej in enumerate(edges):
            if j == idx or not ej.get("pts"):
                continue
            for s1_ in segs_of(pts):
                for s2_ in segs_of(ej["pts"]):
                    tot += seg_overlap_len(s1_, s2_)
        return tot

    def ok_path(v, pts):
        for k in range(len(pts) - 1):
            if any(seg_hits_node(pts[k], pts[k + 1], n)
                   for n in nodes if n["id"] not in (v["src"], v["tgt"])):
                return False
            if any(seg_hits_rect(pts[k], pts[k + 1], r)[0] for r in bands):
                return False
        return True

    def rebuild_occupied():
        occupied.clear()
        for x in edges:
            if not x.get("pts"):
                continue
            for k in range(len(x["pts"]) - 1):
                for c in line_cells(x["pts"][k], x["pts"][k + 1], grid):
                    occupied.add(c)

    def try_repair(victim, cells, tag=""):
        """重排 victim 的端口槽位 / 走线，只接受「总重叠严格下降」。返回是否改动。"""
        v = edges[victim]
        if not v.get("pts"):
            return False
        a, b = by_id[v["src"]], by_id[v["tgt"]]
        sa, sb = v["_sides"]
        base = (v["a_pt"], v["b_pt"])
        trials = [base]
        for dlt in (1, -1, 2, -2):          # 端口立柱本身共线时，挪一格槽位
            for wh in (0, 1):
                nd, sd = (a, sa) if wh == 0 else (b, sb)
                alt = shift_anchor(nd, sd, base[wh], dlt, zmap)
                if alt is None:
                    continue
                tr = (alt, base[1]) if wh == 0 else (base[0], alt)
                if tr not in trials:
                    trials.append(tr)
        cur_over = ovl_with(victim, v["pts"])
        bestv = None
        for tr in trials:
            cand = best_path(a, b, v, banned=cells, fixed=(sa, sb), over=tr)
            if cand is None or not ok_path(v, cand[1]):
                continue
            sc = ovl_with(victim, cand[1])
            if bestv is None or sc < bestv[0]:
                bestv = (sc, cand[1], tr)
        if verbose:
            print(f"  [修复] {tag} 受害 e{victim+1} 当前重叠 {cur_over:.1f} "
                  f"试 {len(trials)} 个槽位变体 → "
                  f"{'无可行' if bestv is None else f'{bestv[0]:.1f}'}")
        if bestv is None or bestv[0] >= cur_over - 0.5:
            return False
        v["a_pt"], v["b_pt"] = bestv[2]
        v["pts"] = bestv[1]
        rebuild_occupied()
        stats["repaired"] += 1
        return True

    rank = {idx: pos for pos, idx in enumerate(order)}
    for _round in range(3):
        fixed_any = False
        for i in range(len(edges)):
            if not edges[i].get("pts"):
                continue
            for j in range(i + 1, len(edges)):
                if not edges[j].get("pts"):
                    continue
                cells, tot = set(), 0.0
                for s1_ in segs_of(edges[i]["pts"]):
                    for s2_ in segs_of(edges[j]["pts"]):
                        L = seg_overlap_len(s1_, s2_)
                        if L > 1.0:
                            tot += L
                            cells |= seg_overlap_cells(s1_, s2_, grid)
                if tot <= 1.0 or not cells:
                    continue
                vics = [j, i] if rank.get(j, 0) > rank.get(i, 0) else [i, j]
                tag = f"e{i+1}×e{j+1} 重叠 {tot:.1f}px"
                for victim in vics:
                    if try_repair(victim, cells, tag):
                        fixed_any = True
                        break
        if not fixed_any:
            break

    stats["tidy"], stats["stub"] = polish(nodes, edges, bands, grid=grid, pad=pad,
                                          verbose=verbose)
    stats["anchors"] = len(taken)
    if verbose:
        print(f"  路由：{stats['total']} 条，兜底 {stats['failed']} 条，"
              f"含拐点 {stats['turned']} 条，占用锚点 {stats['anchors']} 个，"
              f"消共线修复 {stats['repaired']} 条")
    return stats


MINLEG = 20.0    # 进线段短于该值：箭头(≈10px)会把拐弯整段盖住 → 「看不见的拐弯」
PAR_SEP = 8.0    # 「贴行」判定：平行且横向间距小于该值、自由轴有重叠 → 拒绝


def polish(nodes, edges, bands, grid=GRID, pad=PAD, verbose=False):
    """收尾整形（2026-09-21）—— 两件事，每改一处都先验证再落地：

    ① **消台阶**：`H(长) → V(<MINLEG) → H(同向)` 是网格对齐留下的微小台阶，
       合并成「一条长 H + 一条 V」——总长不变、少两个拐点（e7 上的 8px/16px 拐）。
    ② **补进线**：最后一段短于 MINLEG 时，箭头本身就把拐弯盖住了 ——
       肉眼即「箭头没有拐弯、直接顶在盒子上」。把拐点**连同前一拐点**沿进线
       轴向一起外推（进入点/箭头位置不动），让箭头前留出一段看得见的小直线，
       正好落成手绘原图那种「干线 + 短支线」。

    验证口径：轴对齐 / 不碰外人节点(含 pad) / 不压标题带 / 不与人共线重叠 /
    不与人并行贴行(<PAR_SEP) / 只在自有节点的膨胀格内允许走。
    """
    own = {n["id"]: build_obstacles([n], grid, pad) for n in nodes}
    blocked_all = set()
    for cs in own.values():
        blocked_all |= cs

    def segs_of(pts):
        return [(pts[k], pts[k + 1]) for k in range(len(pts) - 1)]

    def seg_ok(p, q, src, tgt, ok_cells, others):
        if abs(p[0] - q[0]) > 0.01 and abs(p[1] - q[1]) > 0.01:
            return False
        for c in line_cells(p, q, grid):
            if c in blocked_all and c not in ok_cells:
                return False
        for n in nodes:
            if n["id"] in (src, tgt):
                continue
            if seg_hits_node(p, q, n, pad):
                return False
        for r in bands:
            if seg_hits_rect(p, q, r)[0]:
                return False
        v = abs(p[0] - q[0]) < 0.01
        for ep in others:
            for (r1, r2) in segs_of(ep):
                if seg_overlap_len((p, q), (r1, r2)) > 0.5:
                    return False
                rv = abs(r1[0] - r2[0]) < 0.01
                if v and rv and abs(p[0] - r1[0]) < PAR_SEP:
                    lo = max(min(p[1], q[1]), min(r1[1], r2[1]))
                    hi = min(max(p[1], q[1]), max(r1[1], r2[1]))
                    if hi - lo > 1.0:
                        return False
                if (not v) and (not rv) and abs(p[1] - r1[1]) < PAR_SEP:
                    lo = max(min(p[0], q[0]), min(r1[0], r2[0]))
                    hi = min(max(p[0], q[0]), max(r1[0], r2[0]))
                    if hi - lo > 1.0:
                        return False
        return True

    def others_of(idx):
        return [x["pts"] for j, x in enumerate(edges) if j != idx and x.get("pts")]

    n_tidy = n_stub = 0
    for idx, e in enumerate(edges):
        if not e.get("pts"):
            continue
        src, tgt = e["src"], e["tgt"]
        ok_cells = own.get(src, set()) | own.get(tgt, set())
        pts = [tuple(p) for p in e["pts"]]

        # ① 消台阶
        for _ in range(8):
            hit = False
            for k in range(1, len(pts) - 2):
                p0, p1, p2, p3 = pts[k - 1], pts[k], pts[k + 1], pts[k + 2]
                H1 = abs(p0[1] - p1[1]) < 0.6
                H3 = abs(p2[1] - p3[1]) < 0.6
                mid_v = abs(p2[0] - p1[0]) < 0.6
                mid_h = abs(p2[1] - p1[1]) < 0.6
                others = others_of(idx)
                if H1 and H3 and mid_v and (p1[0] - p0[0]) * (p3[0] - p2[0]) > 0:
                    if 0.5 < abs(p2[1] - p1[1]) < MINLEG \
                            and abs(p1[0] - p0[0]) > MINLEG and abs(p3[0] - p2[0]) > MINLEG:
                        cand = pts[:k] + [(p3[0], p1[1])] + pts[k + 2:]
                        if seg_ok(cand[k - 1], cand[k], src, tgt, ok_cells, others) \
                                and seg_ok(cand[k], cand[k + 1], src, tgt, ok_cells, others):
                            pts = simplify(cand)
                            hit = True
                            n_tidy += 1
                            break
                if (not H1) and (not H3) and mid_h and (p1[1] - p0[1]) * (p3[1] - p2[1]) > 0:
                    if 0.5 < abs(p2[0] - p1[0]) < MINLEG \
                            and abs(p1[1] - p0[1]) > MINLEG and abs(p3[1] - p2[1]) > MINLEG:
                        cand = pts[:k] + [(p1[0], p3[1])] + pts[k + 2:]
                        if seg_ok(cand[k - 1], cand[k], src, tgt, ok_cells, others) \
                                and seg_ok(cand[k], cand[k + 1], src, tgt, ok_cells, others):
                            pts = simplify(cand)
                            hit = True
                            n_tidy += 1
                            break
            if not hit:
                break

        # ② 补进线
        if len(pts) >= 4:
            p_last, p_prev, p_prev2 = pts[-1], pts[-2], pts[-3]
            stub = abs(p_last[0] - p_prev[0]) + abs(p_last[1] - p_prev[1])
            if 0.5 < stub < MINLEG:
                gone_h = abs(p_last[1] - p_prev[1]) < 0.6
                d0 = int(MINLEG - stub) + 1
                for dd in range(d0, d0 + 57, 4):
                    if gone_h:
                        sg = 1 if p_prev[0] >= p_last[0] else -1
                        c0 = (p_prev2[0] + sg * dd, p_prev2[1])
                        c1 = (p_prev[0] + sg * dd, p_prev[1])
                    else:
                        sg = 1 if p_prev[1] >= p_last[1] else -1
                        c0 = (p_prev2[0], p_prev2[1] + sg * dd)
                        c1 = (p_prev[0], p_prev[1] + sg * dd)
                    cand = pts[:-3] + [c0, c1, p_last]
                    if abs(cand[-4][0] - c0[0]) + abs(cand[-4][1] - c0[1]) < 12.0:
                        continue
                    others = others_of(idx)
                    if seg_ok(cand[-4], c0, src, tgt, ok_cells, others) \
                            and seg_ok(c0, c1, src, tgt, ok_cells, others) \
                            and seg_ok(c1, p_last, src, tgt, ok_cells, others):
                        pts = simplify(cand)
                        n_stub += 1
                        break

        e["pts"] = pts
    if verbose:
        print(f"  整形：消台阶 {n_tidy} 处、补进线 {n_stub} 处")
    return n_tidy, n_stub


def audit_routes(nodes, edges, pad=0.0):
    """检查是否有折线段穿过非端点节点（正交线段 vs 矩形相交）。"""
    by_id = {n["id"]: n for n in nodes}
    bad = []
    for i, e in enumerate(edges):
        pts = e.get("pts") or []
        if len(pts) < 2:
            continue
        skip = {e["src"], e["tgt"]}
        for k in range(len(pts) - 1):
            for n in nodes:
                if n["id"] in skip:
                    continue
                if seg_hits_node(pts[k], pts[k + 1], n, pad):
                    bad.append(f"e{i+1} {e['src']}->{e['tgt']} 段{k} 穿过 {n['id']}({n['label']})")
    return bad
