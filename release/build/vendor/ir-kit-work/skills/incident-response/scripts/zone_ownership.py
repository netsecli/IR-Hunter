#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从 draw.io 源文件提取「分区 → 设备归属」结构，输出与位图路径同一套中间格式。

为什么源文件路径更可靠
    源文件是**读取**（坐标、文本都是精确值），位图是**识别**（OCR 有误差）。
    只要图上有分区框，源文件路径就该优先 —— 位图路径只在「手上只有图」时才用。

关键实现点
  1) 分区框判定：大框 + （虚线 或 非白填充）。draw.io 默认分区框是黑色细虚线，
     若只认灰色虚线会一个都检不出来。
  2) 子节点坐标是**相对父容器**的：沿 parent 链把 group 容器的 x/y 累加上去才是绝对坐标。
     漏了这步，所有设备都会偏移到错误的分区。
  3) 分区标题通常**不是框的 label**，而是框内顶部带的独立 text cell —— 要靠几何关系抽。
  4) 被其他分区框完全包含的框（如管理区内的工具面板）不算独立分区，去嵌套后归属才无歧义。
  5) 边表：连线的**方向**（startArrow/endArrow）与**语义类型**（strokeColor+虚实，
     按图例精确配对）一并导出到 edges 字段 —— 否则「谁连谁」之外的信息会在链路末端整批丢弃。
  6) ★ 标签池里的「纯文本说明」与「设备卡片」必须分开（2026-09-23 第十二轮）。
     drawio 里说明/图例是纯文本 cell（style `text;...`），设备是带形状的卡片
     （`rounded=1;...`）。混在一起会让 arch_audit 的 S3 覆盖度 / M3 能力覆盖把
     「图例与加固要点」这类整句当成设备标签 ⇒ 假 WARN（实测 v10：45% vs 真值 7%）。
     ★ 判别器**不能全局套用** —— 手绘风图（R3）设备本身就是纯文本画的，
     见 is_annotation() 与 gate_usable()。

用法
    python zone_ownership.py <图.drawio> [--out topology.json] [--title-band 0.16]

topology.json 字段
    source / image / zones / outside_zones / ambiguous
    zones[].items / outside_zones  —— **只含设备**
    zones[].notes / outside_notes  —— 图例与加固要点那类**说明文字**（不参与断言）
    edges       —— 边表：起止 + 方向 + 语义类型 + 证据 + 置信度（交 edge_table 统一提取）
    edge_stats  —— 含「弃权」计数（方向读不到 / 颜色不在图例），准确率与弃权率分开统计
    layout      —— 布局语义推断（**inferred**，不是 observed）：纵向层级 / 主干链 /
                   HA 对 / ρ 门控结论。生产图的连线常常无箭头且全灰，方向与语义在
                   属性里物理不存在，只能从布局的统计规律去推 —— 故受 ρ 门控。
"""
import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from edge_table import LEGEND_SRC, extract_edges  # noqa: E402

TAG = re.compile(r"<[^>]+>")


def txt(s):
    """drawio 的 value 里可能带 HTML 标签与多重实体转义，逐层剥干净。"""
    if not s:
        return ""
    import html as H
    s = re.sub(r"<br\s*/?>", "/", s)
    s = TAG.sub("", s)
    s = H.unescape(H.unescape(s))
    return re.sub(r"\s+", " ", s).strip()


def build_index(cells):
    V = {}
    for c in cells:
        g = c.find("mxGeometry")
        if g is None:
            continue

        def f(a, g=g):
            # drawio 的 mxGeometry 里 x/y/w/h 缺省即 0（XML 会省略默认值）。
            # 把缺省当 None 是错的：实测「接入用户」那类子节点只写 y、省略 x，
            # 按 None 处理会让它们被整批跳过（分区看起来是空的）。
            v = g.get(a)
            if v is None:
                return 0.0
            try:
                return float(v)
            except (TypeError, ValueError):
                return 0.0

        V[c.get("id")] = dict(
            id=c.get("id"), val=txt(c.get("value")), style=c.get("style") or "",
            parent=c.get("parent"), v=c.get("vertex") == "1", e=c.get("edge") == "1",
            x=f("x"), y=f("y"), w=f("width"), h=f("height"),
        )
    return V


def abs_pos(V, node):
    """沿 parent 链累加 group 容器的偏移。非 group 的父（图层/根）不贡献偏移。"""
    x, y = node["x"] or 0.0, node["y"] or 0.0
    p = V.get(node["parent"])
    guard = 0
    while p is not None and guard < 40:
        if p["style"].startswith("group"):
            x += p["x"] or 0.0
            y += p["y"] or 0.0
        p = V.get(p["parent"])
        guard += 1
    return x, y


def canvas_extent(V):
    """所有有尺寸顶点 cell 的最大外接范围 —— 把「尺寸阈值」变成与画布无关的比例。"""
    xs, ys = [], []
    for n in V.values():
        if not n["v"]:
            continue
        w, h = n["w"] or 0.0, n["h"] or 0.0
        if w <= 0 or h <= 0:
            continue
        x, y = abs_pos(V, n)
        xs.append(x + w)
        ys.append(y + h)
    return (max(xs) if xs else 1.0), (max(ys) if ys else 1.0)


def find_zones(V, W, H, min_w_ratio=0.05, min_h_ratio=0.04,
               min_w=0.0, min_h=0.0, allow_fill=False):
    """分区框判定：**虚线**矩形 + 相对画布的最小尺寸；再去掉被更大框完全包含的。

    为什么主判据是「虚线」，而不是原来的「大框 +（虚线 或 非白填充）」：
      实测两张布局风格完全不同的真图，虚线矩形集合恰好等于真分区框集合（零误检、零漏检）。
      原判据里的「非白填充」在分层带布局里会失控 —— 78 个设备框全都带 fillColor，
      尺寸阈值一放宽就会整体被误判为分区。⇒ 填充降级为兜底（--allow-fill），
      且要求占画布面积 >= 5%，仅在整图完全没有虚线框时才启用。
    """
    mw = min_w if min_w > 0 else W * min_w_ratio
    mh = min_h if min_h > 0 else H * min_h_ratio
    dashed, filled = [], []
    for n in V.values():
        if not n["v"]:
            continue
        w, h = n["w"] or 0.0, n["h"] or 0.0
        if w < mw or h < mh:
            continue
        st = n["style"]
        x, y = abs_pos(V, n)
        rec = dict(id=n["id"], val=n["val"], x=x, y=y, w=w, h=h,
                   style=st[:120], items=[])
        if "dashed=1" in st:
            rec["dashed"] = True
            dashed.append(rec)
        elif re.search(r"fillColor=#(?!none|fff|ffffff|FFFFFF)", st, re.I):
            rec["dashed"] = False
            filled.append(rec)

    cands = dashed
    if not cands and allow_fill:
        cands = [c for c in filled if c["w"] * c["h"] >= W * H * 0.05]
    if not cands:
        print("[!] 未发现虚线分区框。若该图确实用「实线填充大框」表示分区，"
              "加 --allow-fill 再试；否则本脚本不适用于此图"
              "（无框的逻辑图 / 流程图不适用）。", file=sys.stderr)

    keep = []
    for a in cands:
        contained = any(
            b is not a and b["x"] - 5 <= a["x"] and b["y"] - 5 <= a["y"]
            and a["x"] + a["w"] <= b["x"] + b["w"] + 5
            and a["y"] + a["h"] <= b["y"] + b["h"] + 5
            and b["w"] * b["h"] > a["w"] * a["h"] * 1.2
            for b in cands)
        if not contained:
            keep.append(a)
    return keep


def is_annotation(style):
    """drawio 的**纯文本** cell（style 以 `text` 开头）= 图例 / 加固要点那类说明。

    ★ 单独用它判别是**不安全**的：R3（伙伴手绘原图）44 个有值单元 style 全是
      `text;...`，一个带形状的都没有 —— 手绘风图里设备就是用文字画的。此时套用
      本判别器会把**全部设备**误判成说明。⇒ 必须配合 gate_usable() 按图启用。
    """
    return re.match(r"^text(?:;|$)", style or "") is not None


def gate_usable(V, zone_ids):
    """本图能否启用「纯文本 = 说明」这道门。

    只要存在 1 个**带形状**（非纯文本）的非分区有值单元就返回 True。
    反例实测：R3 返回 False（44/44 全是纯文本）⇒ 该图退化为旧口径，输出零变化。
    """
    for n in V.values():
        if not n["v"] or n["id"] in zone_ids or not n["val"]:
            continue
        if not is_annotation(n.get("style")):
            return True
    return False


def collect_texts(V, zone_ids):
    """所有可能承载设备名 / 标题的 cell。

    排除分区框**按 id**（原来按尺寸）—— 尺寸法是耦合的：为认出宽而薄的分区带必须放宽
    阈值，而阈值一放宽，同一条尺寸判据又会把设备框从标签池里剔掉。
    """
    out = []
    for n in V.values():
        if not n["v"] or n["id"] in zone_ids or not n["val"]:
            continue
        w, h = n["w"] or 0.0, n["h"] or 0.0
        x, y = abs_pos(V, n)
        out.append(dict(text=n["val"], cx=x + w / 2, cy=y + h / 2, x0=x, y0=y,
                        ann=is_annotation(n.get("style"))))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("src", help=".drawio 源文件")
    ap.add_argument("--out", help="输出统一格式的 topology.json")
    ap.add_argument("--title-band", type=float, default=0.16,
                    help="分区标题位于分区顶部这个比例带内")
    ap.add_argument("--min-w-ratio", type=float, default=0.05,
                    help="分区框最小宽度占画布宽的比例，默认 0.05")
    ap.add_argument("--min-h-ratio", type=float, default=0.04,
                    help="分区框最小高度占画布高的比例，默认 0.04")
    ap.add_argument("--min-w", type=float, default=0.0,
                    help="绝对像素宽度下限，>0 时覆盖 --min-w-ratio")
    ap.add_argument("--min-h", type=float, default=0.0,
                    help="绝对像素高度下限，>0 时覆盖 --min-h-ratio")
    ap.add_argument("--allow-fill", action="store_true",
                    help="整图无虚线框时，允许用实线填充大框当分区（兜底）")
    ap.add_argument("--no-layout", action="store_true",
                    help="跳过布局语义推断（默认执行，写入 layout 字段）")
    args = ap.parse_args()

    src = Path(args.src)
    root = ET.fromstring(src.read_text(encoding="utf-8"))
    model = (root if root.tag == "mxGraphModel"
         else root.find(".//mxGraphModel"))
    if model is None:
        print("未找到 mxGraphModel：可能不是 drawio 文件，或 diagram 被压缩"
              "（压缩的需先 base64+inflate 解出）", file=sys.stderr)
        return 2
    cells = model.find("root").findall("mxCell")
    V = build_index(cells)
    W, H = canvas_extent(V)
    zones = find_zones(V, W, H, args.min_w_ratio, args.min_h_ratio,
                       args.min_w, args.min_h, args.allow_fill)
    texts = collect_texts(V, {z["id"] for z in zones})
    zone_ids = {z["id"] for z in zones}
    use_gate = gate_usable(V, zone_ids)
    if not use_gate:
        # 本图设备本身就是纯文本画的（如 R3 手绘图）⇒ 门不可用，退化为旧口径。
        for t in texts:
            t["ann"] = False
    n_dev = sum(1 for t in texts if not t["ann"])
    n_note = len(texts) - n_dev
    print(f"源文件 {src.name} | 画布 {W:.0f}x{H:.0f} | cell {len(cells)} 个 "
          f"| 设备 {n_dev} 个 / 说明 {n_note} 条 | 分区框 {len(zones)} 个")
    if not use_gate:
        print("  ⚠ 本图未见带形状的设备卡片（设备可能就用纯文本画的）"
              "—— 已**停用**「纯文本=说明」判别，说明文字留在标签池内")

    # 1) 分区命名：优先用框自带 label，否则取框内顶部带最靠左上的短文本
    title_ids = set()
    for z in zones:
        inner = [t for t in texts
                 if z["x"] <= t["cx"] <= z["x"] + z["w"] and z["y"] <= t["cy"] <= z["y"] + z["h"]]
        band = [t for t in inner if t["cy"] <= z["y"] + z["h"] * args.title_band]
        band.sort(key=lambda t: (t["y0"], t["x0"]))
        z["title"] = z["val"] or (band[0]["text"] if band else "(未识别出标题)")
        # 只在分区框**自身没有 label** 时才把框内顶部文本当标题消费掉。
        # 框自带 label 时那条顶部文本很可能是一个真实设备 —— 实测被静默吃掉 2 个
        # （「代码提交 分支保护 · 双人评审」「日志采集管道 Agentless」，
        #   都恰是各自链条的第一个设备，丢了也很像"设计如此"）。
        if band and not z["val"]:
            title_ids.add(id(band[0]))
        z["inner_n"] = len(inner)

    # 2) 归属：设备中心点落在哪个分区框内
    orphans, ambiguous = [], []
    for t in texts:
        if id(t) in title_ids:
            continue
        hits = [z for z in zones
                if z["x"] <= t["cx"] <= z["x"] + z["w"] and z["y"] <= t["cy"] <= z["y"] + z["h"]]
        if len(hits) == 1:
            hits[0]["items"].append(t)
        elif not hits:
            orphans.append(t)
        else:
            ambiguous.append((t, [z["title"] for z in hits]))

    ordered = sorted(zones, key=lambda z: (z["y"], z["x"]))
    print("\n=== 分区与归属 ===")
    for z in ordered:
        dev = [t for t in z["items"] if not t["ann"]]
        note = [t for t in z["items"] if t["ann"]]
        print(f"\n【{z['title']}】x {z['x']:.0f}..{z['x']+z['w']:.0f}  "
              f"y {z['y']:.0f}..{z['y']+z['h']:.0f}  含 {len(dev)} 个设备"
              + (f"（另 {len(note)} 条说明）" if note else ""))
        print("    " + "、".join(t["text"] for t in
                                 sorted(dev, key=lambda t: (t["cy"], t["cx"]))))
    dev_o = [t for t in orphans if not t["ann"]]
    note_o = [t for t in orphans if t["ann"]]
    print(f"\n=== 分区外设备（{len(dev_o)} 个）"
          + (f" ｜ 分区外说明 {len(note_o)} 条（已单列 notes）" if note_o else "") + " ===")
    print("    " + ("、".join(t["text"] for t in dev_o) or "(无)"))
    print(f"=== 多归属标签（{len(ambiguous)} 个）===")
    for t, ns in ambiguous:
        print(f"    {t['text']} -> {ns}")

    n_all = sum(len(z["items"]) for z in zones) + len(orphans) + len(ambiguous)
    n_dev_all = (sum(1 for z in zones for t in z["items"] if not t["ann"])
                 + len(dev_o) + sum(1 for t, _ in ambiguous if not t["ann"]))
    print(f"\n归属统计：{n_all - len(orphans) - len(ambiguous)}/{n_all} 唯一归属 | "
          f"{len(orphans)} 无归属 | {len(ambiguous)} 多归属"
          f"   （其中设备 {n_dev_all} 个 / 说明 {n_all - n_dev_all} 条）")

    # 3) 边表：起止 + 方向 + 语义类型。交 edge_table 统一提取，两条链路共用同一份判据，
    #    避免再次各写一份然后漂移（方向被 sorted 抹平、颜色被整段丢弃就是那样发生的）。
    edges, est = extract_edges(src)
    arrow_tok = {"forward": "->", "reverse": "<-", "both": "<->", "none": "--"}
    print(f"\n=== 边表（{len(edges)} 条）===")
    print(f"  绑定：直连 {est['direct']} / 浮动 {est['float']} / 端点未吸附 {est['unresolved']}")
    print(f"  方向：{est['direction']}  ← 弃权 {est['abstain_direction']} 条（图上无箭头）")
    print(f"  语义：{est['kind']}  ← 弃权 {est['abstain_kind']} 条（颜色不在图例内）")
    print(f"  图例依据：{LEGEND_SRC}")
    for e in edges:
        print(f"    {e['src']} {arrow_tok[e['direction']]} {e['tgt']}"
              f"   [{e['kind'] or '未标注'} / {e['confidence']}]")

    # 4) 布局语义推断：从**几何布局**推断数据流结构（纵向层级 / 主干链 / HA 对）。
    #    延迟 import —— layout_semantics 反向依赖本模块的 find_zones/canvas_extent，
    #    顶层 import 会形成循环。
    lay = None
    if not args.no_layout:
        from layout_semantics import analyze as _layout_analyze
        lay = _layout_analyze(str(src))
        q = lay["layout_quality"]
        print("\n=== 布局语义推断（inferred，受 ρ 门控）===")
        print(f"  根节点：{lay['root']['name']!r}（{lay['root']['how']}）")
        print(f"  ρ={q['rho']} n={q['n']} 门控={q['gate'].upper()} 取向={q['orientation']}")
        print(f"  {q['note']}")
        print(f"  主链：{' → '.join(c['name'] for c in lay['main_chain']) or '(无)'}")
        print(f"  HA：名字声明 {len(lay['ha_declared'])} 个 | "
              f"同名双 cell {len(lay['ha_pairs'])} 对")

    if args.out:
        out = {
            "source": str(src),
            "image": {"w": int(W), "h": int(H)},
            "zones": [{"title": z["title"],
                       "rect": [int(z["x"]), int(z["y"]),
                                int(z["x"] + z["w"]), int(z["y"] + z["h"])],
                       "items": [t["text"] for t in
                                 sorted((t for t in z["items"] if not t["ann"]),
                                        key=lambda t: (t["cy"], t["cx"]))],
                       # 说明文字（图例/加固要点）单列 —— 不进 items，避免污染
                       # arch_audit 的 S3 覆盖度与 M3 能力覆盖。见 is_annotation()。
                       "notes": [t["text"] for t in
                                 sorted((t for t in z["items"] if t["ann"]),
                                        key=lambda t: (t["cy"], t["cx"]))]}
                      for z in ordered],
            "outside_zones": [t["text"] for t in dev_o],
            "outside_notes": [t["text"] for t in note_o],
            "ambiguous": [{"text": t["text"], "zones": ns} for t, ns in ambiguous],
            # 边表：把「谁连谁」之外的**方向**与**语义类型**一并落盘 —— 旧版连 edge
            # 字段都没有，36 条边的箭头与颜色在链路末端被整批丢弃。
            "edges": [{"src": e["src"], "tgt": e["tgt"],
                       "src_id": e["src_id"], "tgt_id": e["tgt_id"],
                       "direction": e["direction"], "kind": e["kind"],
                       "bind": e["bind"], "confidence": e["confidence"],
                       "evidence": e["evidence"]} for e in edges],
            "edge_stats": est,
            # 布局语义推断（inferred，非 observed）：见 layout_semantics.py
            "layout": lay,
        }
        Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=2),
                                 encoding="utf-8")
        print(f"\n结构化结果: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
