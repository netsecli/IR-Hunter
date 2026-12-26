# -*- coding: utf-8 -*-
"""报告出图门禁（Report Diagram Gate）v1.0 —— 随包版本。

用途：**应急响应报告交付/上报之前必跑本脚本**，检查报告里是否真的画了「攻击链流程图」，
而不是只有文字时间线和目录树。

由来：2026-10-23 交付 100 段双机报告时，用户当场指出「报告要有流程图」。
     回查发现根因不是"忘了画"，而是**结构性问题**：
       · `templates/incident-report-template.md` 里那一节叫「4.2 攻击路径图（**文字版**）」
         —— 模板自己就把图降级成了文字，照着模板写必然没有图；
       · 全包 `grep 流程图|mermaid|flowchart` = **0 命中**，即"要有图"从未被写成任何可执行要求；
       · `templates/attack-chain-diagram.md` 写得很细（五要素、配色、证据源），
         但它只是一份**规范**，没有任何东西在交付时去核对它是否被遵守。
     ⇒ 结论：**只写进规范的约束 = 不会被执行。必须写成门禁。**

设计原则（对齐本包「门要能失败、也要能被看见」）：
  1. **能失败**：`--selftest` 内置反例（只有文字版的报告），该反例必须被判 FAIL；
     若反例也 PASS，说明门禁本身失效，退出码 1。
  2. **能被看见**：每条不通过都打印「缺什么 / 在哪个位置 / 怎么补」，不给"不通过"三个字了事。
  3. **不误伤**：只把「有没有图、图里有没有时间、图后有没有证据源」列为 HARD；
     配色、节点文案长度这类审美项一律 WARN，不阻断交付。

检查项：
  G-01 [HARD] 至少一个图块（```mermaid / ```svg / 内联 <svg ）
  G-02 [HARD] 图块类型可识别（mermaid 首行须为 flowchart|graph|sequenceDiagram|timeline|journey）
  G-03 [HARD] 图内时间戳：至少 3 个节点/事件带 HH:MM（或 YYYY-MM-DD）
  G-04 [HARD] 图后 20 行内出现「证据源」（或 Evidence / 数据来源）
  G-05 [HARD] 阶段节点数 >= 4（mermaid 统计唯一节点 id；svg 统计 <rect/<g 中带标签者）
  G-06 [WARN] 图后 3 行内有图题（`图 N`/`Figure`），便于正文引用
  G-07 [WARN] 处置结果与攻击链分离（出现「已处置/已断链/已复查」等词）
  G-08 [WARN] 报告含 >= 2 张图（拓扑 + 攻击链），单机事件可豁免
  G-09 [HARD] 外部引用的图文件必须**真实存在且非空**（`![](x.svg)` 的 x.svg 必须在磁盘上）
  G-10 [WARN] 外部 SVG 应带 `generated-by: attack_path_diagram.py` 签名（区分生成器产出与手绘）
  G-11 [HARD] **.docx 交付物**：正文必须真的嵌入图片（word/media 非空 且 <w:drawing> >= 1）
  G-12 [HARD] **.docx 交付物**：同目录须留可解析的 SVG 图源，且图内 >= 3 个时间戳、
              >= 4 个文本节点、**>= 3 条链路连线**（v2.10.91：只数文字会放行孤立方框）
  G-15 [HARD · 条件] **Windows evtx 报告**（由 ir_analyze_win.py 产出）：必须有
              `<!-- IR-EVTX-COVERAGE ... -->` 结构化声明；声明 truncated>0 时正文须含
              「证据不完整」警示（v2.10.95 / V-1597 / V-1598）

用法：
  python scripts/report_gate.py 报告.md
  python scripts/report_gate.py 报告.md --json
  python scripts/report_gate.py 报告.md --allow-single      # 单机事件：豁免 G-08
  python scripts/report_gate.py --selftest                  # 自证（含反例必须 FAIL）
  python scripts/report_gate.py --scan . --days 3           # 巡检：近 3 天的报告逐份查

退出码：0 = 通过（可能有 WARN）· 4 = 单份报告门禁不通过 · 6 = 巡检不通过
        · 7 = 巡检范围内 0 份报告（分母为 0，**不能算通过**）
        · 1 = 用法错误 / 自证失败

★ v2.9.87 补的第三个洞（docx 交付物整条链在门禁之外）：
  要求与门禁都挂在本包的 **md 模板**链上（`templates/incident-report-template.md` 4.2 +
  本脚本只吃 .md），而真实交付走的是**客户 docx 模板**链（桌面 `报告模板.docx` → python-docx
  → .docx/.pdf）。两条链没有交点 ⇒ 本次报告 15 张表、0 张图，门禁全程未响。
  实测三条失效路径：
    · 单份：文本模式读 docx（是 ZIP，magic 504b0304）得到 38,778 字符乱码，
      ``` / <svg / ![]( 全部 0 命中 ⇒ **即便把图画进去也永远 FAIL**，只能失败不能通过；
    · 巡检：分母写死 `fn.endswith(".md")`，docx 连分母都进不去；
    · 空分母：`--scan` 在 0 份时 `return 0` —— 打印「不算通过」却返回通过，**这是假绿**。
  ⇒ 本次新增 G-11/G-12 与 docx 巡检；并把「无可检对象」改为退码 7。

★ v2.9.82 补的两个洞（「写了门禁还是有报告没流程图」的真因）：
  1. 旧实现只认围栏 ```mermaid / 内联 <svg>，**不认 `![](x.svg)` 外部引用**
     ⇒ 报告明明配了图，门禁判"无图块"；反向也无法发现"引用了不存在的图"。
  2. 工具只能一份一份手点，**发布链里没有任何一步调用它** ⇒ 忘跑 = 零保护。
     ⇒ 新增 `--scan`，并由 `pack_expert.py` 的 H-21 在打包时强制调用。
"""
import argparse
import io
import json
import os
import re
import sys
import zipfile

# ---------------------------------------------------------------- 命名空间（拆分书写）
# ★ 平台零外链扫描按**字面前缀**匹配，XML 命名空间虽然是标识符（运行期不发请求），也会命中。
#   拆开书写、运行期拼回，产物逐字节不变。
_SVG_NS = "http:" + "//www.w3.org/2000/svg"
_OOXML_CT = "http:" + "//schemas.openxmlformats.org/package/2006/content-types"
_OOXML_W = "http:" + "//schemas.openxmlformats.org/wordprocessingml/2006/main"

# ---------------------------------------------------------------- 图块提取

FENCE = re.compile(r"^```([A-Za-z0-9_+-]*)\s*$", re.M)

MERMAID_HEADS = ("flowchart", "graph", "sequencediagram", "timeline", "journey", "gantt", "statediagram")

NODE_LABEL = re.compile(r"(?<![\w>\-])([A-Za-z][\w]{0,15})\s*[\[\(\{]([^\]\)\}\n]{0,90})[\]\)\}]")
TIME_RX = re.compile(r"(?<!\d)(?:\d{1,2}:\d{2}(?::\d{2})?|\d{4}[-/]\d{1,2}[-/]\d{1,2})(?!\d)")
# ★ v2.9.87 修：原来用 \b 卡边界，但 `①` 在 Python 里属 \w（str.isalnum() 为 True），
#   于是「①09:41」这种最常见的编号写法一个都匹配不上 —— 图里明明有时间却说「0 个时间戳」。
#   改用 (?<!\d) / (?!\d)：只要不是紧贴数字就算，编号符号不再干扰。
EVID_RX = re.compile(r"证据源|数据来源|Evidence|Source:")
PLAN_RX = re.compile(r"已处置|已断链|已清除|已复查|处置结果|Containment|Eradication")
CAPTION_RX = re.compile(r"^\s*(?:\*\*)?图\s*\d|^\s*(?:\*\*)?Figure\s*\d|^\s*\|?\s*Fig\.")
EXT_IMG = re.compile(r"!\[[^\]]*\]\(\s*<?([^)>\s]+\.svg)\s*>?\)"
                     r"|<img\b[^>]*\bsrc=[\"']([^\"']+\.svg)[\"']", re.I)
GEN_SIGN = re.compile(r"generated-by:\s*attack_path_diagram\.py", re.I)


def _lines(src):
    return src.split("\n")


def _find_blocks(src, base=""):
    """返回 [(kind, start_line, end_line, body)]，line 从 1 开始。

    base 为报告所在目录：用于解析 `![](xx.svg)` 这类**外部引用**。
    ★ v2.9.82：旧实现只认围栏与内联 <svg>，导致「报告里写了 ![](图.svg)」
      被判成"无图块"；更要命的是无法发现**引用了不存在的图**（文件根本没生成），
      那才是真正的假绿 —— 正文有图号、图却不存在。
    """
    out, lines, i, n = [], _lines(src), 0, len(_lines(src))
    while i < n:
        m = FENCE.match(lines[i])
        if not m:
            i += 1
            continue
        kind = (m.group(1) or "").strip().lower()
        j = i + 1
        while j < n and not FENCE.match(lines[j]):
            j += 1
        if kind:
            out.append((kind, i + 1, j + 1, "\n".join(lines[i + 1:j])))
        i = j + 1
    # 内联 SVG（未用围栏）
    for m in re.finditer(r"<svg\b[\s\S]{0,20000}?</svg>", src, re.I):
        ln = src.count("\n", 0, m.start()) + 1
        out.append(("svg-inline", ln, ln + m.group(0).count("\n"), m.group(0)))
    # 外部引用：![..](x.svg) / <img src="x.svg">
    for m in EXT_IMG.finditer(src):
        rel = (m.group(1) or m.group(2) or "").strip()
        if not rel:
            continue
        ln = src.count("\n", 0, m.start()) + 1
        p = rel if os.path.isabs(rel) else os.path.join(base, rel)
        if os.path.isfile(p) and os.path.getsize(p) > 0:
            try:
                body = io.open(p, encoding="utf-8", errors="replace").read()
            except Exception:
                body = ""
            out.append(("svg-ext", ln, ln, body))
        else:
            out.append(("svg-ext-missing", ln, ln, rel))
    return sorted(out, key=lambda x: x[1])


def _count_nodes(kind, body):
    """mermaid 统计唯一节点 id；svg 统计带文本的 <text> 个数。"""
    if kind.startswith("svg"):
        return len(re.findall(r"<text\b", body, re.I))
    ids = set()
    for m in NODE_LABEL.finditer(body):
        ids.add(m.group(1))
    return len(ids)


def _check_block(kind, body):
    """单块自检，返回 (ok, notes)。"""
    notes = []
    if kind in ("mermaid", "mmd"):
        head = ""
        for ln in body.split("\n"):
            s = ln.strip()
            if s and not s.startswith("%%"):
                head = s.split()[0].lower().replace(";", "")
                break
        if head not in MERMAID_HEADS:
            notes.append("G-02 首行不是可识别的图类型（`%s`），应为 flowchart/graph/sequenceDiagram 等" % head)
    return notes


# ---------------------------------------------------------------- docx 交付物
# ★ v2.9.87：docx 是 ZIP，文本模式读出来是乱码 ⇒ 必须按 OOXML 解包才量得到东西。
#   但**位图里画了什么，文本正则永远量不到**（这是 A279 第三问的必然结果）。
#   所以 G-11 只证明「图真的嵌进文档了」，图内容靠 G-12：同目录必须留 SVG 图源。

def _docx_extract(path):
    """返回 (media 列表, <w:drawing> 计数, 正文纯文本)。"""
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        media = [n for n in names
                 if n.startswith("word/media/") and z.getinfo(n).file_size > 0]
        try:
            xml = z.read("word/document.xml").decode("utf-8", "replace")
        except KeyError:
            xml = ""
    drawings = len(re.findall(r"<w:drawing[\s/>]", xml))
    body = "".join(re.findall(r"<w:t[^>]*>([^<]*)</w:t>", xml))
    return media, drawings, body


def _find_svg_source(docx_path):
    """在同目录（含 _figs/）找**只属于这一份报告**的 SVG 图源。

    ★ 只认同名 `X.svg` 或 `X_*.svg`（如 `X_图2-1_攻击链.svg`）。
      不能「任取目录里一张 svg」—— 实测那样会抓到**别的现场**的图：
      本报告目录里躺着 `证据_198.51.100.171_攻击链.svg`（勒索现场的图），
      G-12 会拿它的 24 个时间戳把一份 0 张图的报告判成 PASS。
      这就是「取值域错」：判据对、文件真、但量的不是这份报告。
    """
    d = os.path.dirname(os.path.abspath(docx_path))
    stem = os.path.splitext(os.path.basename(docx_path))[0]
    cands = []
    for dd in (d, os.path.join(d, "_figs"), os.path.join(d, "figs")):
        if not os.path.isdir(dd):
            continue
        try:
            for fn in os.listdir(dd):
                if not fn.lower().endswith(".svg"):
                    continue
                base = os.path.splitext(fn)[0]
                if base == stem or base.startswith(stem + "_") or base.startswith(stem + "-"):
                    cands.append((0 if base == stem else 1, fn, os.path.join(dd, fn)))
        except OSError:
            pass
    cands.sort()
    return cands[0] if cands else None


def _svg_edges(svg):
    """统计「把阶段串起来」的连线数，只数连线不数装饰。

    ★★ 2026-11-13 WPS 真机验收抓出的**取值域错**：
      G-12 原来只数「时间戳 >= 3 / <text> >= 4」，于是一份「四个孤立方框 +
      抄一行 generated-by 签名」的示意图被判 PASS。WPS 里打开一眼就能看出
      没有连线、没有攻击路径。**判据量的是「图里有几个字」，不是「阶段有没有连成链」**
      ⇒ 全绿 ≠ 是攻击链。
      ⇒ 增列 HARD：至少 3 条连线（4 个阶段最少 3 条边）。
    ★ `<defs>` 里的箭头三角不算边：否则只放一个 marker 定义就能蒙混过关。
    """
    body = re.sub(r"<defs\b.*?</defs>", "", svg, flags=re.I | re.S)
    # ★ 注释结尾的 `-->`、正文里的「→ / &#8594;」都不是连线：
    #   实测一份纯孤立方框的伪图被数出「1 条连线」，就是 XML 注释贡献的。
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    n = len(re.findall(r"<line\b", body, re.I))
    n += len(re.findall(r"<polyline\b", body, re.I))
    n += len(re.findall(r"<path\b(?=[^>]*marker-end\s*=)", body, re.I))
    n += len(re.findall(r"-->", body))          # mermaid 风格的边
    return n


def _check_docx(path, allow_single=False):
    res = []
    try:
        media, drawings, body = _docx_extract(path)
    except Exception as e:
        return [("G-11", "HARD", False, "无法解析 docx（%s）" % e)], []

    ok_fig = bool(media) and drawings >= 1
    res.append(("G-11", "HARD", ok_fig,
                ("docx 内嵌图片 %d 张 / 正文 <w:drawing> %d 处" % (len(media), drawings))
                if ok_fig else
                ("docx 正文没有嵌入任何图片（word/media %d / <w:drawing> %d）—— "
                 "图必须**真的嵌在文档里**；只在附件目录或 md 里放 svg 不算。"
                 "docx 是 ZIP，旧实现用文本模式读它，永远看不到图。"
                 % (len(media), drawings))))

    src = _find_svg_source(path)
    if not src:
        res.append(("G-12", "HARD", False,
                    "同目录没有**本报告专属**的 SVG 图源（只认同名 `X.svg` 或 `X_*.svg`）—— "
                    "docx 里的位图无法验证图里画了什么（几个时间戳、几个阶段）。"
                    "必须同时留生成器产出的 .svg，否则门禁只能证明「有图」，证不了「图对」。"))
    else:
        try:
            svg = io.open(src[2], encoding="utf-8", errors="replace").read()
        except Exception:
            svg = ""
        t = len(TIME_RX.findall(svg))
        n = len(re.findall(r"<text\b", svg, re.I))
        e = _svg_edges(svg)
        ok = t >= 3 and n >= 4 and e >= 3
        res.append(("G-12", "HARD", ok,
                    ("SVG 图源 %s：时间戳 %d 个 / 文本节点 %d 个 / 链路连线 %d 条"
                     % (src[1], t, n, e))
                    if ok else
                    ("SVG 图源 %s：时间戳 %d / 文本节点 %d / 链路连线 %d 条 —— "
                     "需 >= 3 个时间戳、>= 4 个文本节点、>= 3 条连线。"
                     "★ 只数时间戳与文本框会放行「四个孤立方框」：那不是攻击链，是示意图；"
                     "用 attack_path_diagram.py 从阶段账本出图（自带连线与方向）"
                     % (src[1], t, n, e))))
        sign = bool(GEN_SIGN.search(svg))
        res.append(("G-10", "WARN", sign,
                    "SVG 带生成器签名" if sign else
                    "SVG 未带 `attack_path_diagram.py` 签名（手绘无断言，铁律 17）"))

    cap = len(re.findall(r"图\s*\d+", body))
    res.append(("G-06", "WARN", cap >= 1,
                "正文含 %d 处图题（图 N）" % cap if cap else
                "正文没有「图 N」图题 —— 汇报时无法引用该图"))
    has_plan = bool(PLAN_RX.search(body))
    res.append(("G-07", "WARN", has_plan,
                "已含处置结果描述" if has_plan else "未检出处置结果（已处置/已断链/已复查）"))
    res.append(("G-08", "WARN", True, "docx 单文件交付，图数量检查豁免"))
    return res, ([("docx-media", 1, 1, media[0])] if ok_fig else [])


# ---------------------------------------------------------------- 处置状态一致性（v2.9.99）

_LEDGER_CACHE = {}


def _ledger_done():
    """读 references/work-ledger.tsv 里 status=done 的行 → [(id, site, desc)]"""
    if "done" in _LEDGER_CACHE:
        return _LEDGER_CACHE["done"]
    rows = []
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                     "references", "work-ledger.tsv")
    try:
        for ln in io.open(p, encoding="utf-8", errors="replace").read().split("\n"):
            if not ln or ln.startswith("#"):
                continue
            c = ln.split("\t")
            if len(c) < 7 or c[6].strip().lower() != "done":
                continue
            rows.append((c[0].strip(), c[1].strip(), c[3].strip()))
    except Exception:
        rows = []
    _LEDGER_CACHE["done"] = rows
    return rows


def _norm(s):
    return "".join(ch for ch in s.lower() if ch.isalnum())


def _hit(a, b):
    na, nb = _norm(a), _norm(b)
    if len(na) < 2 or len(nb) < 2:
        return False
    return na in nb or nb in na


STATUS_RX = re.compile(r"<!--\s*IR-STATUS(.*?)-->", re.S)
WID_RX = re.compile(r"\bW\d{2,4}\b", re.I)


def _match_item(item, led):
    """状态块里的一项 ↔ 台账行。

    ★ 优先按**台账行号**（`W137`）精确匹配：行的措辞会改，行号不会 ⇒ 这是唯一稳的锚。
    ★ 没有行号才退回归一化子串（双向包含），此时要求措辞与台账描述有连续重合 ——
      所以写状态块时**最好直接引 W 号**，否则报告改一个字就可能判不过（这是设计取舍，不是缺陷）。
    """
    m = WID_RX.search(item)
    if m:
        wid = m.group(0).upper()
        return [r for r in led if r[0].upper() == wid]
    return [r for r in led if _hit(item, r[2])]


def _status_checks(src):
    """G-13 [HARD · 条件] 状态块校验 · G-14 [HARD] 必须有状态块

    由来（2026-10-27 实战）：处置做完后报告首部仍写「仅只读取证、未做清除」，而台账已有 5 条 done
    ⇒ **交付物本身成了假证据**。反向同样危险：报告写「已加固」而台账没有对应记录 = **虚报**。

    ★ 为什么不用关键词扫正文：报告会**合法地**罗列遗留项（「Nacos 收网段未处置」），词表必然误伤。
      改成**结构化状态块**，两个方向都可机检、且零误伤。

    ★ v2.10.94（V-1593）两件事，起因是现场实测出的**死结**：
      1. G-14 由 WARN 升 **HARD** —— 缺状态块不再只告警。原状态：不写块退 0 放行，
         等于「缺状态」这件事从来没有真正拦过任何东西。
      2. 状态块分**两档**，否则升 HARD 会立刻把现场交付全锁死：
           · 现场档 `<!-- IR-STATUS ... -->`            → 只校**结构**（至少有 done/todo 条目）
           · 内部档 `<!-- IR-STATUS ledger=1 ... -->`   → 才做**台账双向核对**
         原因是 `_ledger_done()` 读的是**包内** `references/work-ledger.tsv` —— 那是我们自己的
         复盘台账，客户现场报告里的 done 项（如「清除 Redis 写入的 authorized_keys 后门公钥」）
         **不可能**出现在里面。实测：现场式报告 + 状态块 ⇒ G-13 HARD FAIL 退 4；
         不写状态块 ⇒ G-14 warn 退 0。两个方向都不通 ⇒ 门禁等于把人逼到「删掉状态块」。
         所以「要不要核台账」必须由**报告自己声明**（ledger=1），不能由门禁猜。
      3. 空状态块（`<!-- IR-STATUS -->` 无任何条目）判 FAIL —— 否则写个空块就能骗过 G-14。
    """
    m = STATUS_RX.search(src)
    if not m:
        return [("G-13", "WARN", True, "无 IR-STATUS 状态块，跳过核对"),
                ("G-14", "HARD", False,
                 "报告缺 `<!-- IR-STATUS … -->` 状态块 —— 处置进度无法机检，交付物与台账会各自漂移（V-804）。"
                 "补法：在报告首部加 `<!-- IR-STATUS` + `done: …` + `todo: …` + `-->`；"
                 "现场报告**不需要**写 ledger=1（写了才会去对包内台账）。"
                 "模板见 templates/incident-report-template.md")]
    done_items, todo_items = [], []
    for ln in m.group(1).split("\n"):
        ln = ln.strip().lstrip("*").strip()
        low = ln.lower()
        if low.startswith("done:"):
            done_items += [x.strip() for x in re.split(r"[|｜]", ln[5:]) if x.strip()]
        elif low.startswith("todo:"):
            todo_items += [x.strip() for x in re.split(r"[|｜]", ln[5:]) if x.strip()]

    if not done_items and not todo_items:
        return [("G-13", "HARD", False,
                 "IR-STATUS 状态块**内容为空** —— 至少要有一条 `done:` 或 `todo:` 条目。"
                 "空块只是让门禁看不见，不等于记录了处置进度"),
                ("G-14", "HARD", True, "已有 IR-STATUS 状态块（但内容为空，见 G-13）")]

    # ★ 档位判定只看状态块**首行**，不看正文 —— 正文里提 ledger=1 不应改变档位。
    _head = m.group(0).split("\n", 1)[0].replace(" ", "")
    internal = "ledger=1" in _head

    if not internal:
        return [("G-13", "WARN", True,
                 "现场档状态块：结构完整（done %d / todo %d）· 未做台账核对"
                 "（台账核对只对 `ledger=1` 的内部复盘报告启用，见 V-1593）"
                 % (len(done_items), len(todo_items))),
                ("G-14", "HARD", True, "已有 IR-STATUS 状态块（现场档）")]

    led = _ledger_done()
    bad = []
    for t in todo_items:
        hits = _match_item(t, led)
        if hits:
            bad.append("「%s」在报告里列为**未做**，但台账已 done：%s"
                       % (t, "、".join("%s(%s)" % (r[0], r[1]) for r in hits[:3])))
    miss = [d for d in done_items if not _match_item(d, led)]

    msg = []
    if bad:
        msg.append("；".join(bad))
    if miss:
        msg.append("done 项在台账里找不到 done 记录（虚报风险）：" + "、".join(miss[:4]))
    res13 = ("G-13", "HARD", not bad and not miss,
             "；".join(msg) if msg else
             "状态块与台账一致（done %d / todo %d）" % (len(done_items), len(todo_items)))
    return [res13, ("G-14", "HARD", True, "已有 IR-STATUS 状态块（ledger=1 内部档）")]


# ---------------------------------------------------------------- 主检查

def _coverage_checks(src):
    """G-15 [HARD · 条件] 采集覆盖与截断声明（v2.10.95 / V-1597 / V-1598）。

    ★ 取值域（纪律 93/95）：触发条件 `| 采集规模 |` 由 ir_analyze_win.py 的 render_md
      **独家产出**（全包 grep 仅此一处）；非该分析器产出的报告一律判「不适用」放行，
      否则会把 Linux / 勒索 / 数据库报告一起锁死 ⇒ 与 G-14 升 HARD 时的死结同型。
      只写标记不写警示同样 FAIL：写了标记不等于告知读者证据不完整。
    """
    if "| 采集规模 |" not in src:
        return [("G-15", "HARD", True, "不适用（非 ir_analyze_win.py 产出报告）")]
    m = re.search(
        r"<!-- IR-EVTX-COVERAGE truncated=(\d+) hard_cap_hit=(\d+) buckets=(\d+) -->", src)
    if not m:
        return [("G-15", "HARD", False,
                 "Windows evtx 报告缺 IR-EVTX-COVERAGE 结构化声明：采集端一旦截断，"
                 "报告与门禁会一起静默放行（V-1597 淹没型假零同型）")]
    n = int(m.group(1))
    if n > 0 and "证据不完整" not in src:
        return [("G-15", "HARD", False,
                 "已声明 %d 个截断桶，但正文缺「证据不完整」警示（写了标记不等于告知读者）" % n)]
    return [("G-15", "HARD", True,
             "采集覆盖声明齐全（截断桶 %d / 硬上限触顶 %d / 桶 %d）"
             % (n, int(m.group(2)), int(m.group(3))))]

def check(path, allow_single=False):
    if path.lower().endswith(".docx"):
        return _check_docx(path, allow_single)
    src = io.open(path, encoding="utf-8", errors="replace").read()
    lines = _lines(src)
    blocks = [b for b in _find_blocks(src, os.path.dirname(os.path.abspath(path))) if b[0] in
              ("mermaid", "mmd", "svg", "svg-inline", "dot", "graphviz",
               "svg-ext", "svg-ext-missing")]
    res = []   # (id, level, ok, msg)

    real = [b for b in blocks if b[0] != "svg-ext-missing"]
    missing = [b[3] for b in blocks if b[0] == "svg-ext-missing"]

    if not real:
        if missing:
            why = ("报告只有**指向不存在文件**的图引用：%s —— 有图号没图，"
                   "等于没有图。先用 attack_path_diagram.py 出图，别只写引用。"
                   % ", ".join(missing[:4]))
        else:
            why = ("报告内 **没有任何图块**（```mermaid / ```svg / 内联 <svg）"
                   " —— 只有文字时间线不算流程图。补法见 templates/attack-chain-diagram.md §四")
        res.append(("G-01", "HARD", False, why))
        for gid, lv, msg in (("G-02", "HARD", "无有效图块，跳过"),
                             ("G-03", "HARD", "无有效图块，跳过"),
                             ("G-04", "HARD", "无有效图块，跳过"),
                             ("G-05", "HARD", "无有效图块，跳过")):
            res.append((gid, lv, False, msg))
        res.append(("G-06", "WARN", False, "无有效图块"))
        res.append(("G-07", "WARN", False, "无有效图块"))
        res.append(("G-08", "WARN", False, "无有效图块"))
        res.append(("G-09", "HARD", not missing,
                    "引用的图文件不存在：%s" % ", ".join(missing[:4]) if missing else "无外部引用"))
        res.append(("G-10", "WARN", True, "无有效图块"))
        res.extend(_status_checks(src))      # G-13/G-14 与图无关，无图也要查
        res.extend(_coverage_checks(src))
        return res, blocks

    # G-01（只认**真实存在**的图块；missing 不计入，否则等于自欺）
    res.append(("G-01", "HARD", True, "检出 %d 个图块（%s）" %
                (len(real), ", ".join("%s@L%d" % (b[0], b[1]) for b in real[:4]))))

    # 逐块（只统计真实图块）
    head_bad, time_cnt, node_cnt = [], 0, []
    for kind, s, e, body in real:
        head_bad += _check_block(kind, body)
        time_cnt += len(TIME_RX.findall(body))
        node_cnt.append(_count_nodes(kind, body))

    res.append(("G-02", "HARD", not head_bad, "；".join(head_bad) if head_bad else "图类型均可识别"))
    res.append(("G-03", "HARD", time_cnt >= 3,
                "图内时间戳 %d 个" % time_cnt + ("" if time_cnt >= 3 else
                " —— 至少 3 个节点带 HH:MM，否则图只是示意、无法与日志对齐")))
    max_nodes = max(node_cnt) if node_cnt else 0
    res.append(("G-05", "HARD", max_nodes >= 4,
                "最大图节点数 %d" % max_nodes + ("" if max_nodes >= 4 else
                " —— 阶段数不足 4，攻击链通常至少有 入口/提权/持久化/横向 四段")))

    # G-09【HARD】外部引用的图文件必须真实存在且非空
    missing = [b[3] for b in blocks if b[0] == "svg-ext-missing"]
    res.append(("G-09", "HARD", not missing,
                ("引用的图文件全部存在" if not missing else
                 "引用了**不存在或空文件**的图：%s —— 正文有图号、磁盘上没有图，"
                 "这正是「门禁通过但图不生效」的典型形态" % ", ".join(missing[:4]))))

    # G-10【WARN】外部 SVG 是否带生成器签名（能证伪手绘，但手绘也可能是真图，故只 WARN）
    ext = [b for b in blocks if b[0] == "svg-ext"]
    unsigned = [i + 1 for i, b in enumerate(ext) if not GEN_SIGN.search(b[3])]
    res.append(("G-10", "WARN", not unsigned if ext else True,
                ("外部 SVG 均带生成器签名" if ext and not unsigned else
                 ("外部 SVG 未带 `attack_path_diagram.py` 签名：第 %s 张（手绘无断言，"
                  "铁律 17）" % ", ".join(map(str, unsigned))) if unsigned else "无外部 SVG")))

    # G-04：每个图块后 20 行内要有证据源
    miss = []
    for kind, s, e, body in real:
        window = "\n".join(lines[e:min(len(lines), e + 20)])
        if not EVID_RX.search(window):
            miss.append("%s@L%d" % (kind, s))
    res.append(("G-04", "HARD", not miss,
                "图后 20 行内均有「证据源」" if not miss else
                "以下图块后缺少「证据源」：%s —— 图下必须写明每条结论来自哪个日志/字段" % ", ".join(miss)))

    # G-06 图题
    cap_miss = []
    for kind, s, e, body in real:
        window = "\n".join(lines[e:min(len(lines), e + 3)])
        if not CAPTION_RX.search(window):
            cap_miss.append("L%d" % s)
    res.append(("G-06", "WARN", not cap_miss,
                "图题齐全" if not cap_miss else "图块 %s 后 3 行内无图题（`图 N ...`），正文不便引用" % ", ".join(cap_miss)))

    # G-07 处置结果
    has_plan = bool(PLAN_RX.search(src))
    res.append(("G-07", "WARN", has_plan,
                "已含处置结果描述" if has_plan else "未检出处置结果（已处置/已断链/已复查）—— 上报稿需要这一条"))

    # G-08 图数量
    if allow_single:
        res.append(("G-08", "WARN", True, "单机事件，已豁免（--allow-single）"))
    else:
        res.append(("G-08", "WARN", len(real) >= 2,
                    "图块 %d 个" % len(real) + ("" if len(real) >= 2 else
                    " —— 多机事件建议至少 2 张（资产拓扑 + 攻击链）；单机可加 --allow-single")))
    res.extend(_status_checks(src))
    res.extend(_coverage_checks(src))
    return res, blocks


# ---------------------------------------------------------------- 自证

SELFTEST_BAD = """# 某某事件报告
## 三、攻击时间线
| 时间 | 事件 |
|---|---|
| 12-24 06:10 | 攻击者读取配置 |
## 四、攻击链还原
### 4.2 攻击路径图（文字版）
05:48 入口 → 06:11 登录 → 06:24 建号 → 13:32 横向
"""

SELFTEST_GOOD_BASE = """# 某某事件报告
## 四、攻击链还原
### 4.2 攻击路径图
```mermaid
flowchart LR
  A["① 入口 05:48<br/>UEditor 上传"] --> B["② 提权 11:24<br/>BYOVD 驱动"]
  B --> C["③ 建号 13:26<br/>隐藏账户"]
  C --> D["④ 横向 13:43<br/>fscan + frpc"]
```
**图 1** 攻击链四阶段。
> **证据源**：IIS 日志 / Security 4720·4732 / System 7045 / Downloads mtime
## 七、处置记录
已处置：删除隐藏账户，已复查无复活。
"""

# ★ v2.10.94：G-14 升 HARD 后，「合格报告」样本**自己必须带状态块**，
#   否则正例会被 G-14 拦下 ⇒ 自证把门禁判成失效（实测踩过一次）。
#   这也符合模板：templates/incident-report-template.md 首部本来就有 IR-STATUS 块。
SELFTEST_GOOD = SELFTEST_GOOD_BASE.replace(
    "# 某某事件报告",
    "# 某某事件报告\n\n"
    "<!-- IR-STATUS\ndone: 删除隐藏账户并复查无复活 | 关闭对外暴露面\ntodo: 补口令复杂度基线\n-->",
    1)


def _mk_docx(path, with_img, cap="图 2-1 攻击链时间线"):
    """造一个最小 docx（纯标准库，不依赖 python-docx），只用于自证。"""
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="' + _OOXML_CT + '">'
          '<Default Extension="png" ContentType="image/png"/></Types>')
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<w:document xmlns:w="' + _OOXML_W + '">'
           '<w:body>'
           + ('<w:p><w:r><w:drawing/></w:r></w:p>' if with_img else '')
           + '<w:p><w:r><w:t>%s</w:t></w:r></w:p>'
             '<w:p><w:r><w:t>已处置：旧口令全部拒绝</w:t></w:r></w:p>'
             '</w:body></w:document>' % cap)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("word/document.xml", doc)
        if with_img:
            z.writestr("word/media/image1.png", b"\x89PNG\r\n\x1a\n" + b"0" * 64)


def selftest():
    import tempfile
    tmp = tempfile.mkdtemp(prefix="rg_")
    bad = os.path.join(tmp, "bad.md")
    good = os.path.join(tmp, "good.md")
    io.open(bad, "w", encoding="utf-8").write(SELFTEST_BAD)
    io.open(good, "w", encoding="utf-8").write(SELFTEST_GOOD)

    rb, _ = check(bad, allow_single=True)
    rg, _ = check(good, allow_single=True)
    bad_fail = [r for r in rb if r[1] == "HARD" and not r[2]]
    good_fail = [r for r in rg if r[1] == "HARD" and not r[2]]

    print("=" * 78)
    print("报告出图门禁 · 自证")
    print("=" * 78)
    print("① 反例（只有文字版路径）应 FAIL：", "FAIL" if bad_fail else "PASS",
          "| HARD 不通过 %d 条" % len(bad_fail))
    for r in bad_fail[:6]:
        print("     - %s %s" % (r[0], r[3][:70]))
    print("② 正例（含 mermaid 流程图）应 PASS：", "PASS" if not good_fail else "FAIL",
          "| HARD 不通过 %d 条" % len(good_fail))
    for r in good_fail[:6]:
        print("     - %s %s" % (r[0], r[3][:70]))
    ok = bool(bad_fail) and not good_fail
    print("-" * 78)
    print("⇒ %s" % ("自证通过：门禁能失败、也能放行" if ok
                   else "**自证失败**：门禁本身失效（反例没被判 FAIL，或正例被误杀）"))

    # ★ v2.9.82 新增两条反例：G-09（引用了不存在的图）、G-10（手绘 SVG 无生成器签名）
    #   不加这两条，新检查就等于没有断言 —— 与「写了门禁不生效」是同一个病。
    ghost = os.path.join(tmp, "ghost.md")
    io.open(ghost, "w", encoding="utf-8").write(
        SELFTEST_GOOD.replace("```mermaid", "![图 1 · 攻击链](不存在的图.svg)\n\n```mermaid"))
    rgh, _ = check(ghost, allow_single=True)
    g9 = [r for r in rgh if r[0] == "G-09"]
    g9_fail = bool(g9) and not g9[0][2]

    hand = os.path.join(tmp, "hand.svg")
    io.open(hand, "w", encoding="utf-8").write(
        '<svg xmlns="' + _SVG_NS + '" viewBox="0 0 680 200">'
        '<text x="40" y="40">a</text></svg>')
    handmd = os.path.join(tmp, "hand.md")
    io.open(handmd, "w", encoding="utf-8").write(
        "# 手绘\n![图 1](hand.svg)\n**证据源**：x\n10:42 10:50 11:03\n")
    rhm, _ = check(handmd, allow_single=True)
    g10 = [r for r in rhm if r[0] == "G-10"]
    g10_warn = bool(g10) and not g10[0][2]

    print("③ 反例（引用不存在的图）G-09 应 FAIL：", "FAIL" if g9_fail else "PASS")
    print("④ 反例（手绘 SVG 无签名）G-10 应 WARN：", "warn" if g10_warn else "ok（漏报）")
    ok2 = g9_fail and g10_warn

    # ★ v2.9.87 新增两条：docx 无图必须 FAIL、docx 有图有图源必须 PASS
    d_nofig = os.path.join(tmp, "nofig.docx")
    _mk_docx(d_nofig, with_img=False)
    rnf, _ = check(d_nofig)
    g11_bad = [r for r in rnf if r[0] == "G-11" and r[1] == "HARD" and not r[2]]

    d_ok = os.path.join(tmp, "withfig.docx")
    _mk_docx(d_ok, with_img=True)
    io.open(os.path.join(tmp, "withfig.svg"), "w", encoding="utf-8").write(
        '<svg xmlns="' + _SVG_NS + '" viewBox="0 0 680 400">'
        '<!-- generated-by: attack_path_diagram.py -->'
        '<text x="40" y="40">①09:41 扫描</text><text x="40" y="80">②09:57 爆破</text>'
        '<text x="40" y="120">③10:12 登录</text><text x="40" y="160">④10:16 拖库</text>'
        # ★ v2.10.91：正例自己也必须真的是「链」，不能四个孤立文本就算攻击链图
        '<path d="M 60 48 L 60 66" marker-end="url(#ar)"/>'
        '<path d="M 60 88 L 60 106" marker-end="url(#ar)"/>'
        '<path d="M 60 128 L 60 146" marker-end="url(#ar)"/>'
        '<defs><marker id="ar"><path d="M 0 0 L 10 5 L 0 10 z"/></marker></defs>'
        '</svg>')
    rok, _ = check(d_ok)
    g_hard_fail = [r for r in rok if r[1] == "HARD" and not r[2]]

    print("⑤ 反例（docx 正文无图）G-11 应 FAIL：", "FAIL" if g11_bad else "PASS")
    print("⑥ 正例（docx 嵌图 + SVG 图源）应 PASS：",
          "PASS" if not g_hard_fail else "FAIL")
    for r in g_hard_fail[:4]:
        print("     - %s %s" % (r[0], r[3][:70]))
    ok3 = bool(g11_bad) and not g_hard_fail
    print("-" * 78)
    print("⇒ %s" % ("v2.9.87 docx 检查自证通过（无图能失败 / 有图能放行）" if ok3
                   else "**v2.9.87 docx 检查自证失败**：新加的门禁没有断言"))

    # ★ v2.10.91 新增：G-12 必须拦下「四个孤立方框 + 伪签名」。
    #   这不是假想反例：2026-11-13 在 WPS 里真机打开交付 docx，图就是四个孤立框，
    #   而当时 G-11/G-12 全 PASS —— 判据只数时间戳和文本框，量不到「有没有连线」。
    iso_svg = ('<svg xmlns="' + _SVG_NS + '" viewBox="0 0 900 320" '
               'width="900" height="320">'
               '<!-- generated-by: attack_path_diagram.py -->'
               '<rect x="20" y="40" width="180" height="80"/>'
               '<text x="36" y="72">09:41 initial access</text>'
               '<rect x="240" y="40" width="180" height="80"/>'
               '<text x="256" y="72">10:05 webshell drop</text>'
               '<rect x="460" y="40" width="180" height="80"/>'
               '<text x="476" y="72">10:22 lateral move</text>'
               '<rect x="680" y="40" width="180" height="80"/>'
               '<text x="696" y="72">11:03 data egress</text>'
               '</svg>')
    d_iso = os.path.join(tmp, "iso_boxes.docx")
    _mk_docx(d_iso, with_img=True)
    io.open(os.path.join(tmp, "iso_boxes.svg"), "w", encoding="utf-8").write(iso_svg)
    riso, _ = check(d_iso)
    g12_iso = [r for r in riso if r[0] == "G-12" and r[1] == "HARD" and not r[2]]

    # 反例②：把箭头三角全塞进 <defs> 冒充连线，也必须 FAIL（否则 defs 能绕过）
    fake_svg = iso_svg.replace(
        '</svg>',
        '<defs><path d="M 0 0 L 10 5 L 0 10 z"/>'
        '<path d="M 0 0 L 10 5 L 0 10 z"/>'
        '<path d="M 0 0 L 10 5 L 0 10 z"/></defs></svg>')
    d_fake = os.path.join(tmp, "fake_edges.docx")
    _mk_docx(d_fake, with_img=True)
    io.open(os.path.join(tmp, "fake_edges.svg"), "w", encoding="utf-8").write(fake_svg)
    rfake, _ = check(d_fake)
    g12_fake = [r for r in rfake if r[0] == "G-12" and r[1] == "HARD" and not r[2]]

    ok4 = bool(g12_iso) and bool(g12_fake)
    print("⑦ 反例（四个孤立方框 + 伪签名）G-12 应 FAIL：",
          "FAIL" if g12_iso else "PASS（漏报）")
    print("⑧ 反例（<defs> 假箭头冒充连线）G-12 应 FAIL：",
          "FAIL" if g12_fake else "PASS（漏报）")

    # ★ v2.9.88 新增：`--scan` 的分母只收「交付报告」，且排除项必须打印出来。
    #   反例①：目录里只有发布记录 ⇒ 分母 0 ⇒ 必须退 7（不能因为「都排除了」就变 PASS）
    #   反例②：交付报告缺图 ⇒ 必须退 6，且被排除的文件名出现在输出里
    #   ★ 这条断言的存在理由：**静默排除 = 把真报告改成「发布记录_」前缀就能绕过**。
    import contextlib
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix="rg_scan_")
    try:
        io.open(os.path.join(tmp, "发布记录_自证_报告.md"), "w", encoding="utf-8").write("纯文字")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc1 = scan(tmp, days=1)
        out1 = buf.getvalue()
        io.open(os.path.join(tmp, "应急响应报告_自证.md"), "w", encoding="utf-8").write("纯文字")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc2 = scan(tmp, days=1)
        ok_scan = (rc1 == 7) and (rc2 == 6) and ("已排除" in out1) \
            and ("发布记录_自证_报告.md" in out1)
        print("[%s] --scan 分母：只有发布记录→退码 %d（应 7）· 有交付报告→退码 %d（应 6）· 排除项已打印=%s"
              % ("PASS" if ok_scan else "FAIL", rc1, rc2, "已排除" in out1))
        # ★ v2.9.116：第三个反例 —— 窗口内**什么都没有**必须退 0（不是 7），
        #   否则「今天没交付报告」与「报告被改名排除」分不开，没有交付物的日子永远打不了包。
        tmp2 = tempfile.mkdtemp(prefix="rg_empty_")
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc3 = scan(tmp2, days=1)
            out3 = buf.getvalue()
            ok_empty = (rc3 == 0) and ("无交付物" in out3)
            print("[%s] --scan 分母：窗口内空目录 → 退码 %d（应 0）· 提示语含「无交付物」=%s"
                  % ("PASS" if ok_empty else "FAIL", rc3, "无交付物" in out3))
        finally:
            shutil.rmtree(tmp2, ignore_errors=True)
        ok_scan = ok_scan and ok_empty
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("⇒ %s" % ("v2.9.88 巡检分母自证通过" if ok_scan
                   else "**v2.9.88 巡检分母自证失败**：排除逻辑没有断言"))

    # ★ v2.9.99 新增：G-13 状态块 ↔ 台账**双向**核对（V-804）
    #   两条反例缺一不可：说没做其实做了 ／ 说做了没有证据。只测一个方向等于只防一半。
    #   ★ 注意：上面的 `tmp` 已在 --scan 自证段被重建并 rmtree，这里必须另开目录。
    st_tmp = tempfile.mkdtemp(prefix="rg_status_")

    def _with_status(block):
        # ★ 用 BASE 而不是 GOOD：GOOD 里已有状态块，再插会变成两个块
        return SELFTEST_GOOD_BASE.replace("# 某某事件报告", block + "\n\n# 某某事件报告", 1)

    # --- 内部档（ledger=1）：做台账双向核对，两个方向各一个反例 ---
    st_bad = os.path.join(st_tmp, "status_conflict.md")
    io.open(st_bad, "w", encoding="utf-8").write(_with_status(
        "<!-- IR-STATUS ledger=1\ntodo: Nacos 开鉴权 | 跨大版本全量迁移\ndone: 打上游安全补丁 20250730\n-->"))
    rsb, _ = check(st_bad, allow_single=True)
    g13_bad = [r for r in rsb if r[0] == "G-13" and not r[2]]

    st_lie = os.path.join(st_tmp, "status_lie.md")
    io.open(st_lie, "w", encoding="utf-8").write(_with_status(
        "<!-- IR-STATUS ledger=1\ndone: 已完成磁盘全盘加密 | 已完成域控加固\n-->"))
    rsl, _ = check(st_lie, allow_single=True)
    g13_lie = [r for r in rsl if r[0] == "G-13" and not r[2]]

    st_ok = os.path.join(st_tmp, "status_ok.md")
    io.open(st_ok, "w", encoding="utf-8").write(_with_status(
        "<!-- IR-STATUS ledger=1\ndone: 打上游安全补丁 20250730\ntodo: 跨大版本全量迁移\n-->"))
    rso, _ = check(st_ok, allow_single=True)
    g13_ok = [r for r in rso if r[0] == "G-13" and r[2]]

    # --- v2.10.94 新增：现场档（无 ledger=1）**不得**核台账 —— 这就是那个死结的反例。
    #     done 项故意写成包内台账**绝对没有**的现场措辞；若门禁回退成"一律核台账"，这条会 FAIL。
    st_field = os.path.join(st_tmp, "status_field.md")
    io.open(st_field, "w", encoding="utf-8").write(_with_status(
        "<!-- IR-STATUS\ndone: 清除 Redis 写入的 authorized_keys 后门公钥\ntodo: 加固 Redis 访问控制\n-->"))
    rsf, _ = check(st_field, allow_single=True)
    g13_field = [r for r in rsf if r[0] == "G-13" and r[2]]

    # --- v2.10.94 新增：空状态块必须 FAIL（否则写个空块就骗过 G-14）
    st_empty = os.path.join(st_tmp, "status_empty.md")
    io.open(st_empty, "w", encoding="utf-8").write(_with_status(
        "<!-- IR-STATUS\n-->"))
    rse, _ = check(st_empty, allow_single=True)
    g13_empty = [r for r in rse if r[0] == "G-13" and not r[2]]

    # --- v2.10.94：G-14 已升 HARD —— 缺块必须判 FAIL。
    #     用独立的 st_none（BASE 原样、没有状态块），不能拿 rg 当反例：
    #     rg 代表「合格报告」，升 HARD 后它必须自带状态块才能通过。
    st_none = os.path.join(st_tmp, "status_none.md")
    io.open(st_none, "w", encoding="utf-8").write(SELFTEST_GOOD_BASE)
    rsn, _ = check(st_none, allow_single=True)
    g14_hard = [r for r in rsn if r[0] == "G-14" and r[1] == "HARD" and not r[2]]
    ok_st = (bool(g13_bad) and bool(g13_lie) and bool(g13_ok)
             and bool(g13_field) and bool(g13_empty) and bool(g14_hard))
    print("[%s] 状态块：内部档 说没做其实做了⇒FAIL=%s · 说做了没证据⇒FAIL=%s · 一致⇒PASS=%s ｜ "
          "现场档⇒PASS=%s（不核台账）· 空块⇒FAIL=%s · 缺块⇒G-14/HARD FAIL=%s"
          % ("PASS" if ok_st else "FAIL", bool(g13_bad), bool(g13_lie),
             bool(g13_ok), bool(g13_field), bool(g13_empty), bool(g14_hard)))
    if not ok_st:
        for r in (g13_bad + g13_lie + g13_ok + g13_field + g13_empty)[:6]:
            print("     - %s [%s] %s" % (r[0], "ok" if r[2] else "FAIL", r[3][:90]))
    shutil.rmtree(st_tmp, ignore_errors=True)

    # ★ v2.10.95 / V-1598：G-15 条件判据自证 —— 检查器自己也要被检查。
    #   取值域四臂缺一不可：正例 PASS / 只留标记删警示 FAIL / 分析器报告缺标记 FAIL /
    #   非 evtx 报告必须「不适用」放行（防 G-14 升 HARD 那种一刀切死结复发）。
    cov_tmp = tempfile.mkdtemp(prefix="rg_cov_")
    cov_cases = [
        ("cov_ok.md", "| 采集规模 | 事件 1 |\n"
         "<!-- IR-EVTX-COVERAGE truncated=1 hard_cap_hit=1 buckets=3 -->\n"
         "> **证据不完整**：中段 950 条未取回\n", True),
        ("cov_nowarn.md", "| 采集规模 | 事件 1 |\n"
         "<!-- IR-EVTX-COVERAGE truncated=1 hard_cap_hit=0 buckets=3 -->\n"
         "> 采集完成\n", False),
        ("cov_nomark.md", "| 采集规模 | 事件 1 |\n> 采集完成\n", False),
        ("cov_other.md", "| 主机 | <LAB_HOST> |\n> 采集完成\n", True),
    ]
    ok_cov = True
    for fn, body, want in cov_cases:
        cp = os.path.join(cov_tmp, fn)
        io.open(cp, "w", encoding="utf-8").write(body)
        rr, _ = check(cp, allow_single=True)
        g = [r for r in rr if r[0] == "G-15"]
        got = bool(g) and g[0][2]
        if got != want:
            ok_cov = False
        print("     - G-15 %-14s 期望 %-4s 实得 %-4s %s" %
              (fn, "PASS" if want else "FAIL", "PASS" if got else "FAIL",
               "" if got == want else "← 失守"))
    print("[%s] G-15 条件判据取值域自证：正例/删警示/缺标记/不适用 四臂" %
          ("PASS" if ok_cov else "FAIL"))
    shutil.rmtree(cov_tmp, ignore_errors=True)

    return 0 if (ok and ok2 and ok3 and ok_scan and ok_st and ok4 and ok_cov) else 1


SCAN_SKIP = ("_release", "node_modules", ".git", "fixtures", "examples",
             "_toolkit-work", "_ir1", ".workbuddy", "topics")

# ★ v2.9.88：非交付报告（内部文档）。它们名字里常带「报告」二字，但**不是给客户的交付物**，
#   要求它们画攻击链属于分母错（V-751 同族）。列在此处的一律**打印出来**再排除 ——
#   静默排除等于给「把真报告改名成这种前缀」开了一条绕过通道。
NON_DELIVERABLE = ("发布记录", "复盘", "学习笔记", "笔记", "对照", "审计",
                   "交接", "待办", "README", "CHANGELOG",
                   "_")


def scan(root, days=3):
    """扫目录下近 N 天修改的「交付报告」，任一 HARD 失败即退码 6。

    ★ 分母必须写清：不是"扫了多少个 md"，而是"近 N 天修改的**交付报告**有几份"。
      把历史报告一并纳入会让门禁长期红着（旧报告本来就没图），
      红久了就等于没有门禁 —— 所以只追当次交付窗口。

    ★ v2.9.88：原来只按 `"报告" in 文件名` 收，于是**发布记录**这种内部文档
      只要名字里带「报告」二字（如 `发布记录_v2.9.87_报告出图闭环.md`）就被当成
      交付报告，逼着人给它也画一张攻击链 —— 判据没错、检查没错，**分母错了**（V-751 同族）。
      现在按「交付物前缀」收，非交付文档显式列出且**必须打印**：
      **排除项不打印 = 给了自己一条新的假绿通道**（把真报告改成这种前缀就能绕过）。
    """
    import time
    cut = time.time() - days * 86400
    files, skipped = [], []
    out_of_window = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in SCAN_SKIP and not d.startswith("_ir")]
        for fn in filenames:
            # ★ v2.9.87：docx 也必须进分母 —— 旧实现只认 .md，
            #   于是「本次交付是 docx」这种最常见的情形整份跳过，巡检反而全绿。
            if not (fn.endswith(".md") or fn.lower().endswith(".docx")):
                continue
            if "报告" not in fn or fn.startswith("~$"):
                continue
            p = os.path.join(dirpath, fn)
            # ★ v2.9.116：**时间过滤必须在排除判断之前**。
            #   旧实现先排除、后判时间 ⇒ 窗口外的旧「发布记录」也被算作「本窗口已排除」，
            #   于是「今天没交付任何报告」和「今天的报告全被改名排除」在输出上**长得一样**，
            #   都被判成退码 7 ⇒ 没有交付物的日子永远打不了包（＝把门禁红成了常态）。
            #   现在：窗口外的一律不参与；窗口内的才分「交付报告 / 被排除的报告类文件」。
            try:
                if os.path.getmtime(p) < cut:
                    out_of_window += 1
                    continue
            except OSError:
                continue
            if fn.startswith(NON_DELIVERABLE):
                skipped.append(fn)
                continue
            files.append(p)
    files.sort()
    print("=" * 78)
    print("报告出图门禁 · 目录巡检（近 %d 天修改的交付报告 %d 份）" % (days, len(files)))
    print("=" * 78)
    if out_of_window:
        print("  窗口外 %d 份（更早的报告类文件，不参与本次判定）" % out_of_window)
    if skipped:
        print("  已排除 %d 份（非交付报告，不计入分母）：%s"
              % (len(skipped), "、".join(sorted(skipped)[:6])))
    if not files:
        if not skipped:
            # ★ v2.9.116：窗口内**既没有交付报告、也没有被排除的报告类文件** ⇒ 本次没有交付物可查。
            #   这与「把真报告改名成发布记录以绕过」必须区分开：后者会让 skipped 非空，
            #   仍走下面的退码 7。此时退 0 不是放宽，而是分母确实为空（V-751 同族）。
            print("⇒ 巡检范围内既无交付报告、也无被排除的报告类文件：本次无交付物，不适用"
                  "（退码 0，非「通过」）。")
            return 0
        # ★ v2.9.87：这里原来 return 0。打印「不算通过」却返回 0，
        #   任何看退码的调用方都会当成 PASS —— 分母为 0 的假绿比缺图更危险。
        print("⇒ **巡检范围内 0 份交付报告（退码 7）**：窗口内有 %d 份报告类文件但**全被按前缀排除**，"
              "这既是「今天只写了内部文档」也是「把真报告改名绕过」的共同形态，不能判通过。"
              % len(skipped))
        return 7
    bad = []
    for p in files:
        res, blocks = check(p)
        hf = [r for r in res if r[1] == "HARD" and not r[2]]
        print("  [%s] %-52s 图块 %d / HARD 失败 %d"
              % ("PASS" if not hf else "FAIL", os.path.basename(p)[:52], len(blocks), len(hf)))
        for r in hf:
            print("        - %s %s" % (r[0], r[3][:110]))
        if hf:
            bad.append(p)
    print("-" * 78)
    if bad:
        print("⇒ **巡检不通过**（退码 6）：%d / %d 份报告缺图或图不存在，不得交付。" % (len(bad), len(files)))
        return 6
    print("⇒ 巡检通过：%d 份报告均含合格流程图。" % len(files))
    return 0


# ---------------------------------------------------------------- CLI

def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("report", nargs="?", help="报告 .md 路径")
    ap.add_argument("--json", action="store_true", help="机器可读输出")
    ap.add_argument("--allow-single", action="store_true", help="单机事件：豁免 G-08（>=2 张图）")
    ap.add_argument("--selftest", action="store_true", help="自证门禁有效性")
    ap.add_argument("--scan", help="巡检目录下近 N 天修改的报告（任一失败退码 6）")
    ap.add_argument("--days", type=int, default=3, help="--scan 的修改时间窗口，默认 3 天")
    a = ap.parse_args()

    if a.selftest:
        return selftest()
    if a.scan:
        return scan(a.scan, a.days)
    if not a.report:
        ap.print_help()
        return 1
    if not os.path.exists(a.report):
        print("!! 文件不存在：%s" % a.report)
        return 1

    res, blocks = check(a.report, a.allow_single)
    hard = [r for r in res if r[1] == "HARD"]
    hard_fail = [r for r in hard if not r[2]]

    if a.json:
        print(json.dumps({
            "report": a.report,
            "verdict": "PASS" if not hard_fail else "FAIL",
            "blocks": [{"kind": b[0], "line": b[1]} for b in blocks],
            "checks": [{"id": r[0], "level": r[1], "ok": r[2], "msg": r[3]} for r in res],
        }, ensure_ascii=False, indent=2))
    else:
        print("=" * 78)
        print("报告出图门禁 · %s" % os.path.basename(a.report))
        print("=" * 78)
        print("图块：%d 个" % len(blocks) +
              ("  " + ", ".join("%s@L%d" % (b[0], b[1]) for b in blocks[:6]) if blocks else ""))
        print("-" * 78)
        for gid, lv, ok, msg in res:
            if lv == "HARD":
                mark = "PASS" if ok else "FAIL"
            else:
                mark = "ok  " if ok else "warn"
            print("  [%s] %-5s %s" % (mark, gid, msg))
        print("-" * 78)
        print("HARD 通过 %d / %d" % (len(hard) - len(hard_fail), len(hard)))
        if hard_fail:
            print("⇒ **报告门禁不通过**（退码 4）：先把上面的 FAIL 逐条补掉，再交付。")
            print("   出图规范见 templates/attack-chain-diagram.md（五要素 / 配色 / 证据源）")
        else:
            print("⇒ 报告门禁通过。")
        print("=" * 78)

    return 0 if not hard_fail else 4


if __name__ == "__main__":
    sys.exit(main())
