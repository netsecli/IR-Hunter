# -*- coding: utf-8 -*-
"""开工前查重门禁（Pre-work De-dup Gate）v2.4 —— 随包版本。

用途：**在设计任何新实验 / 新判据 / 新能力条目之前**先跑本脚本，避免「先干了活、打包才发现已有覆盖」。
由来：2026-10-16 打包 v1.81.0 时才发现既有 **V-405** 已覆盖 Defender 判据链、**V-388** 已覆盖 C1 明文 HTTP
      —— 此类「重复劳动」在既往已出现 ≥5 次。

本脚本针对旧查重工具（`_check_dup.py`）的四个实测盲区：
  D1 索引陈旧      → **不走外部索引**，直接读**当前包内**内容，永远新鲜
  D2 只查标题      → 两路检索：① 条目路（FV 标题 + CB 描述）② 全文路（references + SKILL + README 逐行，并归因到所属 V-/A- 条目）
  D3 `--kw` 是 AND → 默认 **OR**，并内置同义词扩展
  D4 无强制结论    → 输出**裁决块**，强制四选一（跳过 / 补强 / 订正 / 新变量）

★ 精度要点：**专名优先**。拉丁专名（≥4 字符，如 defender / vmem / sni / rekor）为主判据；
  中文二字通用词（取证 / 检测 / 应急）噪音极高 ⇒ 仅在无专名时回退，且要求同行 ≥2 个不同三字词。

用法（在本包内，或对任意同类专家包）：
  python scripts/prework_gate.py "Defender 检测日志 作取证载体"
  python scripts/prework_gate.py --kw defender,mptrheat,quarantine
  python scripts/prework_gate.py --plan 待推进清单.md
  python scripts/prework_gate.py --selftest
  python scripts/prework_gate.py --sediment              # 沉淀三层门禁（发布前必跑）
  python scripts/prework_gate.py --sediment --fv 624-632 --ta 234-239
  python scripts/prework_gate.py --workledger            # ★ 工作面台账门禁（发布前必跑）
  python scripts/prework_gate.py --workledger --site-root <现场报告目录>   # 加做双向回流比对
  python scripts/prework_gate.py --workledger-selftest   # 11 条自证（能失败 / 不误伤）
  python scripts/prework_gate.py --capability A2         # ★ 按能力查：它靠哪些判据、在什么环境验过
  python scripts/prework_gate.py --capability "持久化"   #   也可用关键词（贴合度排序）
  python scripts/prework_gate.py --coverage              # 全包接线覆盖率（只报告，不判定）
  python scripts/prework_gate.py --audit [N]            # 分层抽查 N 条（默认 60）：原句/推翻注记/弱引用/无落点
  python scripts/prework_gate.py --writeback            # 跨层回写：条目称「某文档还标 ❌」⇒ 该文档改没改
退出码：0 = 未命中 / 门禁通过 · 2 = 查重命中（**先判读再动手**） · 3 = 沉淀门禁不通过 · 1 = 自证失败 / 用法错误

────────────────────────────────────────────────────────────────────────────
■ 沉淀三层门禁（v2.3 新增 · v2.4 加四查 · 2026-10-21 实测教训）

由来：v2.9.18 把 8 条判据写进了基线（结论库）就宣布"已沉淀"，但**没有任何一篇现场文档
     引用它们** —— 现场执行时根本不会翻到。用户追问时才被发现。

**沉淀 = 三层都通，缺一层等于没沉淀**：
  L1 结论库   `references/field-verified-baseline.md`（FV 标题）· `capability-boundaries.md`（表 A 行）
              —— 可检索，但**只有人主动去查时才起作用**
  L2 执行手册 `references/` 下**除两个目录类文件以外**的现场文档正文
              —— 现场按症状翻文档时，能读到这条判据；**这是唯一有实战价值的一层**
  L3 索引     `SKILL.md` 资源索引里的指路（编号或 §锚点）
              —— 决定"遇到这个症状该翻哪一篇"

判定口径（实测得出，不是拍脑袋）：
  · **FV 必须三层齐备**；表 A 只作提示 —— 全包实测 190/239（79.5%）表 A 条目不被他处引用，
    它是「能力清单 / 边界声明」，本来就允许"仅目录"形态，硬性要求会立刻全红。
  · 区间写法 `V-624~V-627` **算覆盖到 625、626**（否则合理引用会被误判为未接线）。
  · ★ **区间符只认 `~` 与 `～`，绝不认 `-`**：包里存在 `V-2026-0042` 这类案号，一旦把 `-`
    当区间符，就会被解析成 `42..2026`，一次吞掉整段新增编号 ⇒ 门禁给出"全绿"的假象。
    另设跨度上限 300，超过即判误匹配。
  · SKILL.md 里的"vX.Y.Z 新增 V-a~V-b"**不算 L2**（那是变更记录，不是执行手册）；
    但算 L3（索引指向）。这条区分是门禁有没有牙齿的关键。

■ 历史欠账盘点（v2.4 新增 · `--coverage` 的四查）

`--sediment` 只管**本轮新增**；`--coverage` 负责回答「**以前有没有留下问题**」，输出四项：
  ① 编号带分布   —— 欠账若按档成批（某档 90%+），说明**整块能力从未投影**，不是零散遗漏；
                    判定单位是「簇」不是「条」（表 A A240）
  ② 索引自指     —— 条目只在 SKILL.md 的**目录索引行**里被枚举 ⇒ 读者顺着索引去查，
                    落点还是结论库本身。这类最容易被误判成「已接线」（V-633）
  ③ 零回溯文档   —— 现场手册正文一条 FV 都不引 ⇒ 手册与证据脱钩（反向断链）
  ④ 悬空引用     —— 引了目录里不存在的编号 ⇒ 改号残留 / 拼写错，现场会翻到空处
★ 仪器精度：案号形态 `V-<年>-<序号>`（如 `V-2026-0042`）必须先整体剥掉，
  否则单编号正则会抠出一个不存在的编号，在 ④ 里被报成假悬空（2026-10-21 实测踩过）。
────────────────────────────────────────────────────────────────────────────
■ 工作面台账门禁（v2.9.80 新增 · 解决「做完了却没沉淀」）

由来（2026-10-24 用户现场指出）：连续做过 5 台靶机的应急响应，中间多轮实验、换过不同模型，
      结果是**已经做完的工作有相当一部分没沉淀进包**。

为什么 `--sediment` 抓不到 —— **它的分母是「本轮新增编号」**：

    做了 12 件事 → 只沉淀 5 件 → 产生 5 个编号
    ⇒ 门禁检查这 5 个编号三层齐备 ⇒ 全绿
    ⇒ 剩下 7 件从来没进编号体系，门禁根本看不见

这与「假零」同族，但发生在**验收侧**：判据没错、检查没错，**错在分母**（同族记录见 V-743 / V-751）。

本门禁把分母换成「**工作面**」：每一条「现场做过并得出结论」的工作单元，必须在
  `references/work-ledger.tsv` 里登记一行并挂到判据号（或带理由豁免）。**登记不出来的行，
  就是这个现场被丢掉的那部分结论。**

规则 WL-01~WL-10（全部 HARD，WL-10 在给了 `--site-root` 时生效）：
  WL-01 台账存在、每行恰好 8 列（多一列 = item 里混进了 TAB）
  WL-02 W 编号从 W1 起连续无缺口（删行 = 掏空分母）
  WL-03 site / date / item 必填，status ∈ {done, gap, exempt}
  WL-04 **不允许存在 gap 行** —— gap 就是「做了没沉淀」
  WL-05 exempt 必须带理由（≥12 字），否则这个机制本身就是后门
  WL-06 v_refs / a_refs 指向的编号必须在结论库里真实存在
  WL-07 引用判据必须被**现场文档正文**引用（L2）；落在本轮新增区间的还要被 SKILL.md 索引到（L3）
  WL-08 台账内不得出现真实网段（site 用代号）
  WL-09 头部声明 `# sites: N` 与实际相等，且每个 site ≥ 2 行
  WL-10 现场报告「判据回流」节声明为结论的判据，必须在台账里找到对应工作单元
★ WL-10 **只认「判据回流」那一节，不认全文**：正文里引用别的判据做背景说明是正常的，
  首版按全文比对一次报出 673 个「未登记」，全是假阳性（仪器误报会让人去改本来对的东西）。
★ 同理 WL-08 放行 `0.0.0.0` / `127.0.0.1` / 广播地址 —— 它们不是「某台机器的地址」。

退出码：0 = 通过 · 3 = 不通过（与沉淀门禁同码，打包器统一裁决）
────────────────────────────────────────────────────────────────────────────
"""
# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import io, math, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SK = os.path.dirname(HERE)                       # …/skills/incident-response
REF = os.path.join(SK, "references")
PKG = os.path.dirname(os.path.dirname(SK))       # 包根
FV = os.path.join(REF, "field-verified-baseline.md")
CB = os.path.join(REF, "capability-boundaries.md")
SKILLMD = os.path.join(SK, "SKILL.md")
README = os.path.join(PKG, "README.md")

MIN, HIGH = 0.12, 0.30

LEXICON = {
    "defender": ["defender", "mptrheat", "mpcomputerstatus", "mppreference", "quarantine",
                 "1116", "1117", "5007", "实时保护", "防病毒", "杀软", "查杀", "隔离", "amp"],
    "明文http": ["meterpreter", "beacon", "handler", "c2", "明文", "回连", "checkin"],
    "内存取证": ["volatility", "vol3", "vmem", "vmsn", "vmss", "isf", "pdb", "符号表", "vad", "e_process", "内存镜像", "内存取证"],
    "winrm": ["winrm", "wsmprovhost", "wmiexec", "5985", "作业对象", "子进程", "会话"],
    "tls_sni": ["sni", "tls", "clienthello", "tshark", "域前置", "ech", "alpn"],
    "rekor": ["rekor", "sigstore", "cosign", "index", "retrieve", "422", "415"],
    "volplug": ["pslist", "psscan", "malfind", "svcscan", "netscan", "dlllist", "handles", "hivelist",
                "memmap", "vadinfo", "vadyarascan", "yarascan", "hivedump", "filescan", "sessions", "getservicesids"],
    "thumbcache": ["thumbcache", "缩略图", "wide.db", "getthumbnailasync", "ishellitemimagefactory",
                   "ithumbnailcache", "shellbag", "jumplist"],
    "adrelay": ["epa", "中继", "relay", "通道绑定", "channel binding", "ldapenforcechannelbinding",
                "smb 签名", "smb signing", "esc8", "esc11", "ntlmrelayx", "certipy", "强制签名"],
    "sidfilter": ["sidhistory", "sid 过滤", "sidfiltering", "跨林", "跨域", "林信任", "tdo",
                  "4675", "krbtgt", "addsidhistory", "drs", "addreplsidhistory", "enable-sid-history"],
    "crashdump": ["crash", "崩溃", "minidump", "memory.dmp", "dumpfile", "crashdumpenabled",
                  "bsod", "蓝屏", "notmyfault", "完整内存转储", "内核转储"],
    "memhorse": ["内存马", "memshell", "webshell", "冰蝎", "哥斯拉", "behinder", "godzilla",
                 "listener 内存马", "filter 内存马", "清除后复验"],
    "vmsnap": ["vmware", "vmrun", "快照", "snapshot", "宿主", "esxi", "hypervisor", "虚拟机逃逸"],
}


def tokens(s):
    return set(re.findall(r"[a-z0-9][a-z0-9_\-\.]{2,}", s.lower()))


def cjk_grams(s, n=2):
    out = set()
    for c in re.findall(r"[\u4e00-\u9fff]+", s):
        out |= {c} if len(c) < n else {c[i:i + n] for i in range(len(c) - n + 1)}
    return out


def expand(q):
    core = tokens(q)
    trig = set()
    ql = q.lower()
    for name, ws in LEXICON.items():
        if name in ql or any(w in ql for w in ws):
            trig.add(name)
            core |= set(ws)
    return core, trig


def load_entries():
    rows = []
    L = io.open(FV, encoding="utf-8").read().split("\n")
    st = [(i, m) for i, l in enumerate(L) for m in [re.match(r"^###\s*(V-\d+)(.*)$", l)] if m]
    for k, (i, m) in enumerate(st):
        end = st[k + 1][0] if k + 1 < len(st) else len(L)
        # ★ v2.9.80 修：自 v2.9.77 起基线改用**两行式标题**（`### V-734` 换行再写结论），
        #   只取编号行会把 title 取成空串 ⇒ 条目路检索对这批条目**完全失明**，
        #   后果是查重判「没做过」→ 下一个会话重做一遍（正是「做完没沉淀」的成因之一）。
        #   编号行无内容时取**下一非空行**；同一缺陷在 `_exp_index.py` 里同批修掉（铁律 7：全量扫）。
        title = m.group(2).strip()
        if not title:
            j = i + 1
            while j < len(L) and not L[j].strip():
                j += 1
            if j < len(L):
                title = L[j].strip()
        rows.append(("FV", m.group(1), re.split(r"—+\s*20\d\d-\d\d-\d\d", title)[0].strip(),
                     "\n".join(L[i + 1:end]), "field-verified-baseline.md:%d" % (i + 1)))
    for i, l in enumerate(io.open(CB, encoding="utf-8").read().split("\n"), 1):
        m = re.match(r"^\|\s*(A\d+)\s*\|(.+)\|\s*$", l.rstrip("\n"))
        if m:
            d = m.group(2).split("|")[0].strip()
            if d and not d.startswith("---"):
                rows.append(("CB", m.group(1), d[:300], "", "capability-boundaries.md:%d" % i))
    return rows


def load_fulltext():
    fs = [os.path.join(REF, f) for f in sorted(os.listdir(REF)) if f.endswith(".md")]
    return [f for f in fs + [SKILLMD, README] if os.path.isfile(f)]


def semaphores():
    L = io.open(FV, encoding="utf-8").read().split("\n")
    fv = [(i + 1, m.group(1)) for i, l in enumerate(L) for m in [re.match(r"^###\s*(V-\d+)", l)] if m]
    L = io.open(CB, encoding="utf-8").read().split("\n")
    cb = [(i + 1, m.group(1)) for i, l in enumerate(L) for m in [re.match(r"^\|\s*(A\d+)\s*\|", l)] if m]
    return {"fv": fv, "cb": cb}


def attr(rel, ln, sem):
    if "field-verified-baseline" in rel:
        cur = None
        for l, v in sem["fv"]:
            if l <= ln:
                cur = v
            else:
                break
        return cur
    if "capability-boundaries" in rel:
        cur = None
        for l, a in sem["cb"]:
            if l <= ln:
                cur = a
            else:
                break
        return cur
    return None


def build_idf(rows):
    df, docs = {}, []
    for _, _, t, _b, _w in rows:
        g = tokens(t) | cjk_grams(t)
        docs.append(g)
        for x in g:
            df[x] = df.get(x, 0) + 1
    n = len(rows)
    return {x: math.log((n + 1) / (c + 1)) + 0.05 for x, c in df.items()}, docs


def gate_one(q, rows, docs, idf, sem, files, top=6):
    core, trig = expand(q)
    latin_core = tokens(q)
    weights = {x: idf.get(x, 0.0) for x in core}          # 未收录词权重置 0，避免稀释分母
    denom = sum(weights.values()) or 1.0
    scored = []
    for (src, rid, title, body, where), dg in zip(rows, docs):
        base = sum(w for x, w in weights.items() if x in dg) / denom
        if latin_core and not any(w in (title + body).lower() for w in latin_core):
            base *= 0.15
        scored.append((base, src, rid, title, where))
    scored.sort(key=lambda x: -x[0])
    eh = [h for h in scored if h[0] >= MIN][:top]

    needles = sorted({w for w in core if len(w) >= 4 and re.match(r"^[a-z0-9_\-.]+$", w)})
    cj3 = sorted({g for g in cjk_grams(q, 3) if len(g) >= 3}) if not needles else []
    hits = []
    for p in files:
        rel = os.path.relpath(p, PKG).replace("\\", "/")
        try:
            for i, line in enumerate(io.open(p, encoding="utf-8", errors="replace"), 1):
                low = line.lower()
                if needles:
                    if any(w in low for w in needles):
                        hits.append((rel, i, attr(rel, i, sem), line.strip()[:150]))
                elif cj3 and sum(1 for g in set(cj3) if g in line) >= 2:
                    hits.append((rel, i, attr(rel, i, sem), line.strip()[:150]))
        except OSError:
            pass
    return eh, hits, trig, needles


SELFTEST = [
    ("Defender 检测日志 作取证载体", ["V-405"]),
    ("C2 C1 明文 HTTP 通道 真载荷 meterpreter", ["V-388"]),
    ("VMware 快照内存 vol3 叠层 vmem", ["V-74", "V-289"]),
    ("volatility 内存取证 插件 pslist", ["V-29", "V-75"]),
    ("TLS 1.3 SNI 解析 tshark", ["V-383", "V-385"]),
    ("Rekor sigstore 索引键 cosign", ["V-489"]),
]


def selftest(verbose=True):
    rows = load_entries(); idf, docs = build_idf(rows); sem = semaphores(); files = load_fulltext()
    ok = True
    for q, want in SELFTEST:
        eh, hits, _t, _n = gate_one(q, rows, docs, idf, sem, files)
        ids = {r for _, _, r, _, _ in eh} | {a for _, _, a, _ in hits if a}
        miss = [w for w in want if w not in ids]
        if miss:
            ok = False
        if verbose:
            print("  [%s] %-36s 期望 %-16s 实际TOP %s" % ("OK " if not miss else "MISS", q[:36],
                  ",".join(want), ",".join(r for _, _, r, _, _ in eh[:3])))
    print("自证：%s（%d 例）" % ("全部命中 ✅" if ok else "存在漏检 ❌", len(SELFTEST)))
    return 0 if ok else 1


# ===========================================================================
# 沉淀三层门禁（Sediment Gate）
# ===========================================================================
RV = re.compile(r"V-(\d{1,4})\s*[~～]\s*V?-?(\d{1,4})")      # ★ 不含 '-'：见文件头说明
RA = re.compile(r"\bA(\d{1,4})\s*[~～]\s*A?-?(\d{1,4})")
SPAN_CAP = 300                    # 区间跨度上限，超过即判误匹配
CATALOGS = ("field-verified-baseline.md", "capability-boundaries.md",
            "judgment-index.md", "capability-judgment-map.md", "known-limits.md")
# ★ 后三个都是**生成物/汇总视图**：它们引用全量编号是正常的，不能当"现场文档"去查悬空引用

# ★ v2.9.24「非实测层」声明豁免（见 V-639 与表 A A241）
#   框架 / 法规 / 登记簿 / 管理流程类文档本来就不产生可测判据，永久报红会让指标失去信号价值。
#   格式：<!-- no-fv-layer: 层级名 | 理由 -->  必须给理由，且只在前 NOFV_HEAD_LINES 行内有效
#   （限制在头部，避免正文里「举例说明这种声明」的引用被误当成豁免）。
NOFV_DECL = re.compile(r"<!--\s*no-fv-layer:\s*([^|>\n]{2,40})\|\s*([^>\n]{8,200}?)\s*-->")
NOFV_HEAD_LINES = 20

# ★ v2.9.25 归属表：把「编号 → 归属现场文档」落成数据，让接线判定**有向**。
#   由来（v2.9.24 之后用户追问）：无向口径只问「有没有任何现场文档提到过」，
#   于是治理类文档把某条当**案例/变更记录**引用一次，也会被算成「已接线」。
#   实测后果：V-391 / V-393 只出现在 SOP 的缺陷台账里，V-500 / V-501 只出现在
#   验收文档的「纪律实例」行里 —— 它们的归属文档（database / cross-kernel /
#   windows-persistence）一条都没引，却一直显示已接线。
#   换模型写作只会让这个误差漂移，不会让它可判定；把它变成数据的唯一办法是
#   显式写下归属边。**人工介入点因此从「每次抽查 631 条」收缩为「一次性建档」。**
OWNER_TSV = os.path.join(SK, "scripts", "fv-owner.tsv")


def _load_owner():
    r"""读归属表。返回 (owner, src)。

    行格式：`V编号 <TAB> 归属文档 <TAB> src <TAB> note`
    owner 为 `-` 表示**显式豁免**（结论已被后续条目推翻，按设计不单独接线）。
    src 取值：solo / rule / manual / fallback / exempt —— 只用于说明该行怎么定出来的。
    """
    owner, src = {}, {}
    if not os.path.isfile(OWNER_TSV):
        return owner, src
    for ln in io.open(OWNER_TSV, encoding="utf-8", errors="replace"):
        if ln.startswith("#") or not ln.strip():
            continue
        c = ln.rstrip("\n").split("\t")
        if len(c) < 3:
            continue
        try:
            n = int(c[0].strip())
        except ValueError:
            continue
        owner[n], src[n] = c[1].strip(), c[2].strip()
    return owner, src


def _cited(text):
    r"""提取一段正文里被引用的 V / A 编号；区间写法展开为逐条。

    ★ 两个必须做的裁剪，都来自同一类事故（案号被当成编号）：
      ① 区间符只认 ~ / ～。若把 `-` 也算进来，`V-2026-0042` 会被解析成 42..2026，
         一次覆盖整段新增编号 ⇒ 门禁假绿（2026-10-21 实测踩过）。
      ② 先把案号形态 `V-<4位年>-<4位序号>` 整体剥掉。否则 `V-(\d+)` 会从
         `V-2026-0042` 里抠出一个根本不存在的 `V-2026`，在反向审计里被报成
         「悬空引用」（2026-10-21 历史复查时实测，属仪器假阳，不是文档错）。
    """
    text = re.sub(r"V-\d{4}-\d{4}", " ", text)
    vs = {int(x) for x in re.findall(r"V-(\d+)", text)}
    as_ = {int(x) for x in re.findall(r"\bA(\d+)\b", text)}
    for m in RV.finditer(text):
        a, b = sorted((int(m.group(1)), int(m.group(2))))
        if 0 < b - a <= SPAN_CAP:
            vs |= set(range(a, b + 1))
    for m in RA.finditer(text):
        a, b = sorted((int(m.group(1)), int(m.group(2))))
        if 0 < b - a <= SPAN_CAP:
            as_ |= set(range(a, b + 1))
    return vs, as_


def _field_docs():
    """现场文档 = references 下除两个目录类文件以外的全部 .md"""
    out = {}
    for f in sorted(os.listdir(REF)):
        if f.endswith(".md") and f not in CATALOGS:
            out[f] = io.open(os.path.join(REF, f), encoding="utf-8", errors="replace").read()
    return out


def _merged_ids():
    """读 capability-boundaries 的墓碑表：`| `A151` | **A158** | 原因 |` ⇒ [151, ...]

    ★ 为什么单列一个函数：`--coverage` 要报「已并入 N 条」，而 N 的唯一真源是墓碑表本身。
      从别处推（例如 上界 − 行数）会把「历史缺号」也算进来 —— 那是另一回事。
    """
    try:
        t = io.open(CB, encoding="utf-8", errors="replace").read()
    except Exception:
        return []
    return sorted(int(x) for x in re.findall(r"(?m)^\| `A(\d+)` \| \*\*A\d+\*\*", t))


def _entries():
    fv = io.open(FV, encoding="utf-8").read()
    cb = io.open(CB, encoding="utf-8").read()
    v = {int(x) for x in re.findall(r"(?m)^###\s*V-(\d+)", fv)}
    a = {int(x) for x in re.findall(r"(?m)^\|\s*A(\d+)\s*\|", cb)}
    return v, a


def latest_ranges():
    """从 README 版本表最后一行解析本轮新增区间。

    ★ 关键语义（踩过一次）：README 里的 `FV 622→623` 是**条目数**，不是编号；
      编号空间有 9 处历史缺号，所以「新增 1 条」对应的是 **V-632**，不是 V-623。
      正确算法 = **编号上界 − (新增条数 − 1) … 编号上界**。
      表 A 编号连续，直接用 `表 A 238→239` 推 (239, 239) 即可。

    ★★ v2.9.75 补一条：上面对表 A 的假设**已经不成立** —— 自 v2.9.72 起出现过
      「计数不变/微增但编号上界跳了」的版本（A256~A258 是在计数 249→252 的过程中增补的），
      于是 `ar = (计数前+1, 计数后)` 会算出**错区间**（实测 v2.9.75 算出 A253~A255，
      真实新增是 A259~A261）。⇒ 版本行里**显式写出的「新增编号 V-a~b / A-c~d」优先**，
      读不到才退回旧算法。**别再用「计数差」去反推编号**，这是两套空间。
    """
    if not os.path.isfile(README):
        return None, None
    rows = [l for l in io.open(README, encoding="utf-8").read().split("\n")
            if re.match(r"^\| v\d+\.\d+\.\d+ \|", l)]
    if not rows:
        return None, None
    last = rows[-1]

    # ① 显式编号（首选）
    # ★ v2.9.76 修两处（同一轮里两个缺陷互相掩盖，表现为「区间整体前移 5」）：
    #   (a) 版本行常写成 `V-729~733`（第二个数省略前缀）⇒ 原正则要求 `V-` 前缀，
    #       匹配失败后**静默退回计数反推分支**，看起来像「显式分支没生效」；
    #   (b) 退回后 `上界 728->733` 又被 `上界\s*(\d+)` 抓住**第一个**数 728 ⇒ 算出 724~728。
    #   ⇒ 前缀改为可选；上界一律取该行**最后一个**数字（区间写法取右端）。
    mv_ex = re.search(r"新增编号\s*V-(\d+)\s*(?:→|->|~|～)\s*(?:V-)?(\d+)", last)
    # ★ 2026-10-25（v2.9.89）：原正则要求结尾有区间符 `~A-b`，于是「新增编号 … / A288」
    #   这种**单号写法**匹配失败 ⇒ 静默退回下面的「表 A a->b 计数反推」分支 ⇒
    #   计数 281→282 被读成「新增 A282」，而真实新增是 **A288** ⇒ **检查了错的编号**
    #   （A282 本来就沉淀过，于是全绿 —— 假绿，V-740 取值域错同族）。
    #   修法：区间符后的右端改为**可选**，单号时左=右。
    ma_ex = re.search(r"新增编号[^|]*?A(\d+)\s*(?:(?:→|->|~|～)\s*(?:A)?(\d+))?", last)

    vr = None
    mv = re.search(r"FV\s*(\d+)\s*(?:→|->|~)\s*(\d+)", last)
    mu = re.search(r"上界\s*(\d+)\s*(?:→|->|~|～)\s*(\d+)", last) or \
        re.search(r"上界\s*(\d+)", last)
    if mv:
        n_new = int(mv.group(2)) - int(mv.group(1))
        hi = int(mu.group(mu.lastindex)) if mu else int(mv.group(2))
        if n_new > 0:
            vr = (hi - n_new + 1, hi)
        elif n_new == 0:
            vr = (0, 0)          # 显式声明「本轮无新增」（如 `FV 623→623`）
    if mv_ex:
        vr = (int(mv_ex.group(1)), int(mv_ex.group(2)))

    ar = None
    ma = re.search(r"表\s*A\s*(\d+)\s*(?:→|->|~)\s*(\d+)", last)
    if ma:
        lo, hi = int(ma.group(1)) + 1, int(ma.group(2))
        if hi >= lo:
            ar = (lo, hi)
    if ma_ex:
        _lo = int(ma_ex.group(1))
        _hi = int(ma_ex.group(2)) if ma_ex.group(2) else _lo
        ar = (_lo, _hi)
    return vr, ar


_META_DOCS = {
    "acceptance-criteria-selfcheck.md", "release-drift-review-sop.md",
    "linux-cookbook-errata.md", "ir-program-and-reporting.md",
    "cn-incident-reporting.md", "external-knowledge-intake.md",
}


def orphan_triage(verbose=True):
    """孤儿判据五类分级 —— 把「没写编号」与「真缺覆盖」分开。

    ★ 五类定义为固定的字段判定（分类器在维护侧，不随包发布）；核心判据都是**确定的字段**，不靠词义猜测：
      B 文档级覆盖：所属文档有「落点=该文档且无 V 号」的能力 ⇒ 已能被 --capability 查到
      E 代表性余量：所属文档的能力**引用了同文档其他判据** ⇒ 能力行是「代表性引用」，余量正常
      F 元判据层  ：文档属元层面（判据自检/发布纪律/法规转录），不要求挂取证能力
      G 已转移    ：条目标题写明「已由 V-xxx 闭环/推翻」⇒ 编号保留但结论已转移
      A/C/D       ：真缺口（同文档有能力却没引用任何同文档判据 / 文档无任何能力落点 / 无归属）
    """
    rows = _capability_rows()
    own = _v_owner()
    vt = _v_titles()
    allv = {int(x) for x in re.findall(r"(?m)^###\s*V-(\d+)", io.open(FV, encoding="utf-8", errors="replace").read())}
    edges = {(n, v) for n, _, vids, _ in rows for v in vids}
    orphans = sorted(allv - {v for _, v in edges})

    doc_caps = {}
    doc_doclevel = set()
    for n, d, vids, doc in rows:
        for f in (doc or "").split(","):
            if not f:
                continue
            doc_caps.setdefault(f, []).append((n, set(vids)))
            if not vids:
                doc_doclevel.add(f)

    cnt = {"B 文档级覆盖": 0, "E 代表性余量": 0, "F 元判据层": 0, "G 已转移": 0,
           "A 真未挂": [], "C 无同文档能力": [], "D 无归属": []}
    for v in orphans:
        d = own.get(v)
        title = vt.get(v, ("",))[0]
        if re.search(r"已由\s*V-\d+\s*(闭环|推翻)", title):
            cnt["G 已转移"] += 1
            continue
        if not d:
            cnt["D 无归属"].append(v)
            continue
        if d in doc_doclevel:
            cnt["B 文档级覆盖"] += 1
            continue
        caps = doc_caps.get(d)
        if not caps:
            if d in _META_DOCS:
                cnt["F 元判据层"] += 1
            else:
                cnt["C 无同文档能力"].append(v)
            continue
        if any(own.get(x) == d for _, vids in caps for x in vids):
            cnt["E 代表性余量"] += 1
        else:
            cnt["A 真未挂"].append(v)

    real = cnt["A 真未挂"] + cnt["C 无同文档能力"] + cnt["D 无归属"]
    if verbose:
        print()
        print("  ⑥ 孤儿判据分级（未被任何能力行引用的 %d 条）" % len(orphans))
        print("     B 文档级覆盖 %d · E 代表性余量 %d · F 元判据层 %d · G 已转移 %d"
              % (cnt["B 文档级覆盖"], cnt["E 代表性余量"], cnt["F 元判据层"], cnt["G 已转移"]))
        print("     **真缺口 %d 条**（A 真未挂 %d · C 无同文档能力 %d · D 无归属 %d）"
              % (len(real), len(cnt["A 真未挂"]), len(cnt["C 无同文档能力"]), len(cnt["D 无归属"])))
        for tag in ("A 真未挂", "C 无同文档能力", "D 无归属"):
            for v in cnt[tag][:6]:
                print("       [%s] V-%d  %s" % (tag[0], v, own.get(v, "-")))
        print("     判读：**「没写编号」≠「缺覆盖」** —— B/E 两类已能被 `--capability` 查到；")
        print("           F/G 是元层与已转移。只有 A/C/D 需要动，先补落点再谈挂载。")
    return cnt


def coverage_report(verbose=True):
    """全包接线覆盖率 + 历史欠账盘点（只报告，不判定）。

    ★ 2026-10-21 起不止报总数，还要回答四个「以前有没有问题」：
      ① 欠账集中在哪些编号带（成批未投影，而非零散漏）
      ② 有多少条只是「索引自指」——SKILL.md 的基线索引行枚举了编号，
         读者顺着索引去查，落点仍是结论库本身，永远到不了执行手册
      ③ 哪些现场文档一条证据都没回溯（反向断链：手册与证据脱钩）
      ④ 悬空引用：现场文档引了目录里不存在的编号（改号残留 / 拼写错）
    """
    ev, ea = _entries()
    docs = _field_docs()
    cv, ca = set(), set()
    where = {}
    for f, txt in docs.items():
        x, y = _cited(txt)
        cv |= x
        ca |= y
        for n in x:
            where.setdefault(n, []).append(f)
    mv = sorted(ev - cv)
    ma = sorted(ea - ca)
    print("=" * 78)
    print("■ 全包接线覆盖率（严格口径：仅 references 现场文档正文，不含 SKILL.md、不含两个目录）")
    print("  FV  条目 %3d · 已接线 %3d · 未接线 %3d（%.1f%%）"
          % (len(ev), len(ev) - len(mv), len(mv), 100.0 * len(mv) / max(1, len(ev))))
    # ★ v2.9.43：已知边界清单是**生成物** —— 正文改了没重生成，用户手里就会是过期清单
    _dec_n, _dec_m = _known_limits_declared()
    _act = _known_limits_actual()
    if _dec_n is None:
        print("  已知边界清单：**缺失**（应存在 references/known-limits.md）")
    elif _dec_n != _act:
        print("  已知边界清单：正文 %d 条 vs 清单声明 %d 条 ⇒ **需重生成**"
              "（维护侧 `make_known_limits.py`）" % (_act, _dec_n))
    else:
        print("  已知边界清单：%d 条 · %d 篇，与正文一致" % (_act, _dec_m or 0))
    print("  表 A 条目 %3d · 已接线 %3d · 未接线 %3d（%.1f%%）"
          % (len(ea), len(ea & ca), len(ma), 100.0 * len(ma) / max(1, len(ea))))
    # ★ v2.9.38：条目数 ≠ 编号上界 —— 合并进别行的旧号不再计入条目，但**编号不重排**（否则
    #   基线里「订正 A151」这类叙事会失去锚点）。两者一起报，省得每轮都被问「为什么对不上」。
    print("       上界 A%d · 已并入 %d 条（墓碑表；旧号仍可检索）"
          % (max(ea), len(_merged_ids())))
    # ★ v2.9.32：豁免与作废**单列** —— 否则「表 A 未接线 4」每轮都要被人当成欠账问一遍。
    #   这也是「度量骗人」的同族：把「按设计不该接」与「该接没接」混成一个数。
    ev_own, _ev_src = _load_owner()
    exempt_v = sorted(n for n, d in (ev_own or {}).items() if d == "-")
    _cb = io.open(CB, encoding="utf-8", errors="replace").read()
    dead_a = sorted({int(m.group(1)) for m in
                     re.finditer(r"(?m)^\|\s*A(\d+)\s*\|.*?已作废", _cb)})
    if exempt_v:
        print("  ↳ FV 显式豁免 %3d 条（结论已被推翻，见基线 §零；**不计入欠账**）"
              % len(exempt_v))
        print("      %s" % ", ".join("V-%d" % n for n in exempt_v))
    if dead_a:
        print("  ↳ 表 A 作废行 %3d 条（对应已作废判据；**不计入欠账**）：%s"
              % (len(dead_a), ", ".join("A%d" % n for n in dead_a)))
        if set(dead_a) <= set(ma):
            print("      ⇒ 上列「未接线 %d」含这 %d 条属设计，实际待补 **%d** 条"
                  % (len(ma), len(dead_a), len(ma) - len(dead_a)))
    # ★ v2.9.189 语义抽检（G2 全量 59 条人工判读）：把「目录形态」与「真欠账」分开报。
    #   审核结论：54 条描述完整且都带 V-xxx 编号，只是没被现场文档反向引用 —— 设计允许；
    #   真欠账（空壳能力：既无描述也无判据编号）为 0。混成一个数每轮都会被误读成欠账。
    _cb_lines19 = _cb.split("\n")
    _by_a19 = {}
    for _l19 in _cb_lines19:
        _m19 = re.match(r"^\|\s*A(\d+)\s*\|(.*)$", _l19)
        if _m19:
            _by_a19[int(_m19.group(1))] = _m19.group(2)
    _live19 = [n for n in ma if n not in set(dead_a)]
    _shell19 = [n for n in _live19
                if len(_by_a19.get(n, "").strip()) < 20
                and not re.search(r"V-\d+|A\d+", _by_a19.get(n, ""))]
    print("      ⇒ 目录形态 %d 条（描述完整 / 含判据编号，能力清单允许仅目录）；"
          "**真欠账 %d 条**（空壳能力）%s"
          % (len(_live19) - len(_shell19), len(_shell19),
             ("：" + ", ".join("A%d" % n for n in _shell19[:8])) if _shell19 else ""))
    if mv:
        print("  FV 未接线（前 30）：%s" % ", ".join("V-%d" % n for n in mv[:30]))
    if ma:
        print("  表 A 未接线（前 30）：%s" % ", ".join("A%d" % n for n in ma[:30]))

    # ① 编号带分布：看欠账是「成批未投影」还是「零散漏」
    print("\n  ① 欠账分布（每档 50 个编号，仅列未接线 >0 的档）")
    print("     编号带          未接/总数   占比   该档首个未接编号")
    for lo in range(1, (max(ev) // 50 + 1) * 50 + 1, 50):
        tot = [n for n in ev if lo <= n < lo + 50]
        bad = [n for n in mv if lo <= n < lo + 50]
        if not bad:
            continue
        print("     V-%3d~%3d      %3d/%3d   %3.0f%%   V-%d"
              % (lo, lo + 49, len(bad), len(tot), 100.0 * len(bad) / max(1, len(tot)), bad[0]))

    # ② 索引自指：只在 SKILL.md 的目录索引行里出现
    if os.path.isfile(SKILLMD):
        selfref = set()
        for ln in io.open(SKILLMD, encoding="utf-8", errors="replace"):
            if ln.lstrip().startswith("|") and ("references/field-verified-baseline.md" in ln
                                                or "references/capability-boundaries.md" in ln):
                selfref |= _cited(ln)[0]
        n_self = len(set(mv) & selfref)
        print("\n  ② 索引自指：无 L2 的 %d 条中，%d 条（%.0f%%）只在 SKILL.md 的目录索引行里被枚举"
              % (len(mv), n_self, 100.0 * n_self / max(1, len(mv))))
        print("     判读：这类条目「看起来被索引过」，但索引指向结论库自身 ⇒ 读者永远落不到执行手册。")

    # ③ 零回溯现场文档（反向断链）
    #    ★ v2.9.24：允许「非实测层文档」显式声明豁免 —— 框架 / 法规 / 登记簿 / 管理流程类文档
    #    本来就不产生可测判据，永久报红会让这个指标彻底失去信号价值（狼来了）。
    #    声明格式（必须落在文件前 20 行内）：<!-- no-fv-layer: 层级名 | 理由 -->
    #    要求给理由，就是为了让它成为一个「需要想清楚」的动作，而不是随手加一行绕过门禁。
    #
    #    ★★★ 判定顺序必须是「先声明、后引用」，理由是实测踩到的（V-640）：
    #    给这五篇加声明时，说明文字里写了「判定规则见 V-639」⇒ 它们当场就不再被判为零回溯。
    #    也就是说**只要在零回溯文档里补一句「详见 V-xxx」，告警就消失了，而文档本身一条结论都没有**。
    #    引用他篇判据 ≠ 本篇接线，所以声明判定必须前置，不能靠「有没有出现编号」来兜。
    declared, undeclared = [], []
    for f, t in sorted(docs.items()):
        head = "\n".join(t.split("\n")[:NOFV_HEAD_LINES])
        m = NOFV_DECL.search(head)
        if m:
            declared.append((f, m))          # 声明优先：不论是否引用他篇判据
        elif not (_cited(t)[0] & ev):
            undeclared.append((f, None))
    if declared or undeclared:
        print("\n  ③ 零回溯现场文档：未声明 %d 篇 · 已声明非实测层 %d 篇"
              % (len(undeclared), len(declared)))
        for f, _ in undeclared:
            print("     [待处理] %s" % f)
        for f, m in declared:
            print("     [已声明] %-38s %s | %s" % (f, m.group(1).strip(), m.group(2).strip()[:64]))
        print("     判读：① 已声明项不计入欠账，但**理由须人工确认成立** —— 「没写编号」与「不该有编号」是两件事；")
        print("           ② ★ 出现过编号**不等于**本篇接线（引用他篇判据即可消警）⇒ 本项只看声明，不看引用。")

    # ④ 悬空引用（引了目录里没有的编号）
    dang = sorted(cv - ev)
    if dang:
        print("\n  ④ 悬空引用 %d 处（现场文档引用了目录里不存在的编号）：" % len(dang))
        for n in dang[:12]:
            print("     V-%-5d ← %s" % (n, ", ".join(sorted(set(where.get(n, [])))[:3])))

    # ⑤ 有向口径：归属文档必须引用该编号（v2.9.25 新增）
    #    ★ 与上方总数的区别：总数只问「有没有任何现场文档提到过」，本项问
    #      「**该条目的归属文档**有没有落地它」。治理文档/验收文档把它当案例引用，
    #      在总数里算接线，在本项里不算 —— 这就是「自身结论 vs 别处结论」的分界。
    owner, osrc = _load_owner()
    if owner:
        exempt = sorted(n for n in ev if owner.get(n) == "-")
        covered = [n for n in sorted(ev) if owner.get(n, "") not in ("", "-")]
        missing = sorted(n for n in ev if owner.get(n, "") == "")
        wired_d = [n for n in covered if owner[n] in where.get(n, [])]
        bad_d = [n for n in covered if owner[n] not in where.get(n, [])]
        fake = [n for n in bad_d if where.get(n)]        # 别处引了，归属没引
        print("\n  ⑤ 有向口径（归属文档必须引用该编号；豁免 %d 条不计）" % len(exempt))
        print("     归属已建档 %d/%d · 接线 %d · 未接线 %d（%.1f%%）"
              % (len(covered), len(ev), len(wired_d), len(bad_d),
                 100.0 * len(bad_d) / max(1, len(covered))))
        if missing:
            print("     [待建档] %d 条无归属行：%s" % (len(missing),
                  ", ".join("V-%d" % n for n in missing[:12])))
        if fake:
            print("     ★ 真假接线 %d 条（别的文档引了、归属文档没引 —— 无向口径看不到）：" % len(fake))
            for n in fake[:12]:
                others = ", ".join(sorted(f for f in where.get(n, []) if f != owner[n])[:3])
                print("        V-%-5d 归属 %-40s 仅被 %s 引用" % (n, owner[n], others))
        if bad_d:
            print("     未接线按归属文档聚合（= 该补写的小节）：")
            agg = {}
            for n in bad_d:
                agg.setdefault(owner[n], []).append(n)
            for f, ns in sorted(agg.items(), key=lambda x: -len(x[1])):
                print("        %-52s %3d 条" % (f, len(ns)))
        if exempt:
            print("     显式豁免：%s（%s）" % (", ".join("V-%d" % n for n in exempt),
                  "、".join(sorted({osrc.get(n, "") for n in exempt}))))
        print("     判读：本项只报数不阻断。建档方式 = 把「哪篇文档承载哪条判据」写进 fv-owner.tsv，")
        print("           而不是「哪篇文档提到过它」；归属有争议时人工裁决，规则只负责给候选。")

    orphan_triage(verbose)


    print("\n  判读：表 A 为能力清单，允许「仅目录」；**FV 是本轮必须接线的对象**。")
    print("  历史欠账不阻断发布，但每轮须报数（口径固定，便于看趋势）。")
    return 0


AUDIT_MAP_TITLE = "## 附：能力映射（表 A）"
AUDIT_OVER = ("推翻", "证伪", "订正", "已作废", "以 V-")


def _classify_citation(num, txt):
    """把「某条判据在其归属文档里的引用形态」分成四档。

    ★ 为什么需要这一层：无向口径只问「有没有出现」，而有向口径只问「归属文档有没有出现」，
      两者都看不出「出现的位置是不是正文」。本函数按**出现位置**分档：
        原句陈述 / 含推翻措辞（粗分类）/ 弱引用（只在文末「能力映射」索引节）/ 无落点
    """
    head, _, tail = txt.partition(AUDIT_MAP_TITLE)
    pat = re.compile(r"V-0*%d(?!\d)" % num)
    body = [ln for ln in head.split("\n")
            if pat.search(re.sub(r"V-\d{4}-\d{4}", " ", ln))]
    inmap = [ln for ln in tail.split("\n")
             if pat.search(re.sub(r"V-\d{4}-\d{4}", " ", ln))]
    if body:
        if any(any(k in ln for k in AUDIT_OVER) for ln in body):
            return "推翻注记"
        # ★ v2.9.33：语义抽检发现「原句陈述」里混着**指针/旁证句** —— 编号确实在正文里，
        #   但那句只是「见 V-xxx」「同族」这类指引，并不是结论本身。
        # ★ v2.9.34 修正两处**误判**（实测 201 条里大量是标题被算成指针）：
        #   ① **标题行绝不算指针** —— `## 三bis、…（V-582）` 是**节级落地**，正文就在下面；
        #   ② 去掉「短行（<45 字）即指针」这条规则 —— 它把「（V-596）表格行」这类**实质结论**也扫进来了。
        #      ⇒ 只保留唯一形态：出现「见/详见/参见/另见/同族/同上」且紧跟指向。
        if any(ln.lstrip().startswith("#") for ln in body):
            return "原句陈述"
        # ★ v2.9.34 第二次修正：**区间指针行**（如「完整实证见基线 V-296~V-301」）会把区间内
        #   每个编号都染成「指针」，即使该编号在同一节里另有实质结论句（实测 §4quater 就是这样被误判）。
        #   ⇒ 判定改为：只有当**所有**命中行都是指针形态时才归「指针/旁证句」；
        #   只要有一行是实质表述，就算原句陈述。
        ptr = re.compile(r"(见|详见|参见|另见|同族|同上)\s*[^。；]{0,8}(V-|FV|§)")
        subst = [ln for ln in body if not ptr.search(ln.strip())]
        return "原句陈述" if subst else "旁证句（不计欠账）"
    if inmap:
        return "弱引用"
    return "无落点"


def _map_row_only(num, txt):
    """「全部命中都落在映射行里」= 需人工看一眼（★ 提示，不计欠账）。

    ★ 为什么只提示不判定：分节引用表（`§1 九类… | V-413 · … · V-421`）与汇总行同样是表格，
      编号一个不少、看着「正文里有」，但那一行可能只是**索引**，也可能真是压缩后的结论。
      两者的差别是语义 → 规则判不了，于是标记出来交给人，而不是算成欠账或算成通过。
    """
    head = txt.partition(AUDIT_MAP_TITLE)[0]
    pat = re.compile(r"V-0*%d(?!\d)" % num)
    hits = [ln for ln in head.split("\n")
            if pat.search(re.sub(r"V-\d{4}-\d{4}", " ", ln))]
    if not hits:
        return False
    for ln in hits:
        s = ln.strip()
        if not s.startswith("|"):                    # 有非表格行 ⇒ 已落到正文
            return False
        if len(re.findall(r"V-\d+", s)) < 3 or ("§" not in s and "节" not in s):
            return False                             # 只认「一行挤着 ≥3 编号 + 节号」
    return True


def _note_targets(num, txt, ev):
    """推翻注记里提到的「以谁为准」必须是基线里的真实条目。

    ★ 为什么单独查：注记写「已被 V-9xx 推翻」而 V-9xx 根本不存在时，
      读者会以为有据可查 —— 这是比「没落点」更隐蔽的一种失真（错结论带着假出处）。
    返回 (注记行数, 不存在的编号集合)
    """
    head, _, tail = txt.partition(AUDIT_MAP_TITLE)
    pat = re.compile(r"V-0*%d(?!\d)" % num)
    bad, lines = set(), 0
    for ln in head.split("\n"):
        if not pat.search(re.sub(r"V-\d{4}-\d{4}", " ", ln)):
            continue
        if not any(k in ln for k in AUDIT_OVER):
            continue
        lines += 1
        for m in re.finditer(r"V-(\d+)", re.sub(r"V-\d{4}-\d{4}", " ", ln)):
            v = int(m.group(1))
            if v != num and v not in ev and v > 0:
                bad.add(v)
    return lines, bad


def citation_audit(n=60, verbose=True):
    """分层抽查：等距抽 N 条判据，按引用形态分档（只报告，不判定）。

    设计要点（都是踩过的）：
      ① **等距抽样**而非随机：同一批数据两次跑结果一致，便于看趋势；
      ② **编号必须容忍前导零**：文档里有 `V-06` 这种写法，`V-6` 匹配不上会误报「无落点」；
      ③ **先自证再量别人**：四条合成样本必须分别落到四档，否则分类器本身不可信。
    """
    ev, _ = _entries()
    docs = _field_docs()
    owner, _src = _load_owner()
    syn = {
        "stmt": "实测结论：这条判据在真机上成立，且必须按属性级判，不能按标签判（V-1）。\n\n"
                + AUDIT_MAP_TITLE + "\n",
        "ptr": "详见 V-1。\n\n" + AUDIT_MAP_TITLE + "\n",
        "over": "（V-1）的结论已被 V-9 推翻\n\n" + AUDIT_MAP_TITLE + "\n",
        "map": "正文与该判据无关\n\n" + AUDIT_MAP_TITLE + "\n- **A1** → V-1\n",
        "none": "正文与该判据无关\n\n" + AUDIT_MAP_TITLE + "\n",
        # ★ v2.9.35 反向自证（本轮两次误判的教训）：
        #   ① 区间指针行（`见基线 V-1~V-9`）**不得**把区间内的编号染成「指针」——
        #      只要本编号另有结论句，就必须判「原句陈述」；
        #   ② 只有标题带编号、正文无句子的，仍算节级落地（原句陈述）。
        "range_ptr": ("完整实证与原始输出见基线 V-1~V-9。\n\n"
                      "实测结论：这条判据在真机上成立，且必须按属性级判（V-1）。\n\n"
                      + AUDIT_MAP_TITLE + "\n"),
        "head_only": "## 三bis、磁盘镜像离线（V-1）\n\n正文讲别的事。\n\n"
                     + AUDIT_MAP_TITLE + "\n",
        # ★ v2.9.36：「映射行独占」—— 编号挤在分节引用表的一行里，正文没有别的句子。
        "maprow": ("| §1 九类面 | **V-1 · V-2 · V-3** | FV 逐条对应 |\n\n"
                   + AUDIT_MAP_TITLE + "\n"),
        # ★ 对照组：映射行之外另有结论句 ⇒ 不算映射行独占，不应提示。
        "maprow_plus": ("| §1 九类面 | **V-1 · V-2 · V-3** | FV 逐条对应 |\n\n"
                        "实测结论：这条在真机上成立（V-1）。\n\n"
                        + AUDIT_MAP_TITLE + "\n"),
    }
    selfok = (_classify_citation(1, syn["stmt"]) == "原句陈述"
              and _classify_citation(1, syn["ptr"]) == "旁证句（不计欠账）"
              and _classify_citation(1, syn["over"]) == "推翻注记"
              and _classify_citation(1, syn["map"]) == "弱引用"
              and _classify_citation(1, syn["none"]) == "无落点"
              and _classify_citation(1, syn["range_ptr"]) == "原句陈述"
              and _classify_citation(1, syn["head_only"]) == "原句陈述"
              and _map_row_only(1, syn["maprow"])
              and not _map_row_only(1, syn["maprow_plus"]))
    keys = sorted(ev)
    step = max(1, len(keys) // max(1, n))
    picks = keys[::step][:n]
    stat = {"原句陈述": 0, "旁证句（不计欠账）": 0, "推翻注记": 0, "弱引用": 0, "无落点": 0, "豁免": 0}
    weak = []
    bad_notes = {}          # 编号 -> 注记里引用的不存在条目
    mapped = []              # 全部命中都在映射行里（提示档，不计欠账）
    for num in picks:
        d = owner.get(num, "")
        if d == "-":                      # 显式豁免（结论已被推翻）≠ 无落点
            stat["豁免"] += 1
            continue
        if not d or d not in docs:
            stat["无落点"] += 1
            weak.append((num, "无归属文档"))
            continue
        kind = _classify_citation(num, docs[d])
        stat[kind] += 1
        if kind == "推翻注记":
            _nl, _bad = _note_targets(num, docs[d], ev)
            if _bad:
                bad_notes[num] = sorted(_bad)
        if kind == "原句陈述" and _map_row_only(num, docs[d]):
            mapped.append((num, d))
        if kind in ("弱引用", "无落点"):
            weak.append((num, kind))
    if verbose:
        print("=" * 78)
        print("■ 接线质量分层抽查（等距 %d 条 / 全包 %d 条）" % (len(picks), len(keys)))
        print("  分类器自证（八条合成样本）：%s" % ("通过" if selfok else "★ 失败 —— 下面的数字不可信"))
        print("  原句陈述 %d · 旁证句 %d（不计欠账）· 含推翻/订正措辞 %d · 弱引用 %d · 无落点 %d · 豁免 %d（不计入欠账）"
              % (stat["原句陈述"], stat["旁证句（不计欠账）"], stat["推翻注记"],
                 stat["弱引用"], stat["无落点"], stat["豁免"]))
        print("     ★ 「旁证句」= 编号在正文里、但该处只是「见 V-xxx / 出处 / 比较」这类旁证，"
              "**已声明不计欠账**（出处行本该存在）；")
        print("       真正要盯的是「弱引用」（只在文末索引节）与「无落点」（正文与索引都没有）。")
        print("     ★ 第二档是**粗分类**：只说明「引用句里出现推翻/订正/已作废」这类措辞，"
              "**不等于本条被判据推翻**；")
        print("       实测误标形态：某行在「订正别处过期状态」时顺带提到本条 ⇒ 也会落进这一档。")
        if bad_notes:
            print("  ★ 注记指向校验：%d 条的「以谁为准」指向了**基线里不存在的编号**：" % len(bad_notes))
            for num, bad in list(bad_notes.items())[:10]:
                print("     V-%-4d → %s" % (num, ", ".join("V-%d" % b for b in bad)))
        else:
            print("  注记指向校验：全部注记指向的编号均存在于基线")
        if mapped:
            print("  [提示·不计欠账] 映射行独占 %d 条 —— 全部命中都挤在「分节引用 / 汇总表」的一行里，"
                  "看不出是索引还是压缩结论，需人工看一眼：%s"
                  % (len(mapped), ", ".join("V-%d" % n for n, _d in mapped[:12])))
        else:
            print("  映射行独占：0 条（编号都落在正文句子或小节标题上）")
        if weak:
            print("  [待人工看] %d 条：" % len(weak))
            for num, kind in weak[:15]:
                print("     V-%-4d %s" % (num, kind))
        print("  判读：『弱引用』= 该编号只出现在文末能力映射索引节 ⇒ 读者在正文里找不到；")
        print("        『无落点』先怀疑检索式（前导零/案号），再怀疑数据。")
    return 0 if selfok else 1


def sediment_gate(fv_range=None, a_range=None, verbose=True):
    """沉淀三层门禁：L1 结论库 / L2 执行手册 / L3 索引"""
    ev, ea = _entries()
    if fv_range is None:
        fv_range, a_range = latest_ranges()
    if fv_range == (0, 0):            # 版本行显式声明「本轮无新增 FV」
        if verbose:
            print("=" * 78)
            print("■ 沉淀三层门禁 · 本轮版本记录声明「无新增 FV 判据」（形如 `FV 623→623`）⇒ 跳过三层检查")
            print("  若实际有新增，请显式指定：--fv <起>-<止> [--ta <起>-<止>]")
        return 0
    if not fv_range:
        print("无法从 README 版本表解析本轮区间 ⇒ 请显式给定 --fv 624-632 [--ta 234-239]")
        return 1
    docs = _field_docs()
    covv, cova = {}, {}
    for name, txt in docs.items():
        x, y = _cited(txt)
        for n in x:
            covv.setdefault(n, []).append(name)
        for n in y:
            cova.setdefault(n, []).append(name)
    skv, ska = _cited(io.open(SKILLMD, encoding="utf-8").read())

    rows, fails = [], []
    for n in range(fv_range[0], fv_range[1] + 1):
        l1, l2, l3 = n in ev, n in covv, n in skv
        rows.append(("V-%d" % n, l1, l2, l3, ",".join(covv.get(n, []))))
        if not (l1 and l2 and l3):
            fails.append(("V-%d" % n, [w for w, ok in
                                        (("结论库", l1), ("执行手册", l2), ("索引", l3)) if not ok]))
    arows, awarn = [], []
    if a_range:
        for n in range(a_range[0], a_range[1] + 1):
            l1, l2, l3 = n in ea, n in cova, n in ska
            arows.append(("A%d" % n, l1, l2, l3, ",".join(cova.get(n, []))))
            if not (l1 and l2 and l3):
                awarn.append(("A%d" % n, [w for w, ok in
                                          (("结论库", l1), ("执行手册", l2), ("索引", l3)) if not ok]))

    if verbose:
        print("=" * 78)
        print("■ 沉淀三层门禁 · 本轮区间 FV %d~%d%s"
              % (fv_range[0], fv_range[1],
                 ("  / 表 A %d~%d" % a_range) if a_range else ""))
        print("  L1 结论库（目录有条目） · L2 执行手册（现场文档正文引用） · L3 索引（SKILL.md 指路）")
        print("  %-7s %-4s %-4s %-4s %s" % ("条目", "L1", "L2", "L3", "L2 落点"))
        for r in rows + arows:
            print("  %-7s %-4s %-4s %-4s %s"
                  % (r[0], "OK" if r[1] else "✗", "OK" if r[2] else "✗",
                     "OK" if r[3] else "✗", r[4][:40] or "-"))
        print("\n  ── 裁决 ──")
        if fails:
            for rid, miss in fails:
                print("     FAIL %-7s 缺：%s" % (rid, " / ".join(miss)))
            print("     ⇒ 判据只进了结论库，现场翻不到（或索引没指路）。**补齐后再发布**。")
        else:
            print("     PASS 本轮 FV 判据三层齐备（结论库 → 执行手册 → 索引）")
        if awarn:
            print("     提示 表 A 未三层齐备 %d 条（%s）—— 能力清单允许仅目录形态，不阻断发布"
                  % (len(awarn), ", ".join(x[0] for x in awarn[:8])))
    return 3 if fails else 0


# ==============================================================================
# ■ 工作面台账门禁（v2.9.80 新增 · 解决「做完了但没沉淀」）
#
# 由来（用户 2026-10-24 指出）：先后做了 5 台靶机的应急响应，中间经过多轮实验、
#   甚至换过不同模型，结果**已经做完的工作有相当一部分没有沉淀进专家包**。
#
# 为什么现有 `--sediment` 抓不到：**它的分母是「本轮新增编号」**——
#   先有了 V 编号，再去查这个编号三层齐不齐。于是出现下面这种循环论证：
#     · 某个现场做了 12 件事，只沉淀了 5 件（= 只产生 5 个编号）；
#     · 门禁检查这 5 个编号三层齐备 ⇒ **全绿**；
#     · 剩下 7 件从来没进编号体系，**门禁根本看不见它们**。
#   这是「假零」在验收侧的变体 —— 不是判据错，是**分毋错**（同族：V-743）。
#
# 本门禁把分母换成「**工作面**」：每一条「现场做过并得出结论」的工作单元，必须在
#   `references/work-ledger.tsv` 里登记一行，并挂到判据号（或带理由豁免）。
#   **登记不出来的行，就是这个现场被丢掉的那部分结论。**
#
# 规则（WL-01 ~ WL-10）：
#   WL-01 [HARD] 台账存在、每行恰好 8 列（多一列 = item 里混进了 TAB）
#   WL-02 [HARD] W 编号从 W1 起连续无缺口（删行 = 掏空分母）
#   WL-03 [HARD] site / date / item 必填，status ∈ {done, gap, exempt}
#   WL-04 [HARD] **不允许存在 status=gap 的行** —— gap 就是「做了没沉淀」
#   WL-05 [HARD] exempt 必须带理由（≥12 字），否则这个机制本身是后门
#   WL-06 [HARD] v_refs / a_refs 指向的编号必须在结论库里真实存在
#   WL-07 [HARD] 引用判据必须被**现场文档正文**引用（L2）；落在本轮新增区间的还要
#               被 SKILL.md 索引到（L3，严格口径与 --sediment 一致）
#   WL-08 [HARD] 台账内不得出现真实网段（site 用代号，禁止 IPv4 字面量）
#   WL-09 [HARD] 头部声明 `# sites: N`，实际 site 数必须相等，且每个 site ≥ 2 行
#   WL-10 [WARN] 给了 --site-root 时做双向回流：报告里引用的 V 必须在台账里登记
# ==============================================================================
WORKLEDGER = os.path.join(REF, "work-ledger.tsv")
WL_STATUS = ("done", "gap", "exempt")
WL_IP = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b")
# ★ 首版把 `bind 0.0.0.0` 判成了「真实网段」，属**仪器假阳性**（正是本包铁律 2 警告的那类：
#   判据不命中先怀疑判据；这里是判据命中于不该命中的东西）。三个非环境地址一律放行：
#   通配监听 0.0.0.0 / 受限广播 255.255.255.255 / 回环 127.0.0.1 —— 它们不是「某台机器的地址」。
WL_IP_OK = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}
WL_BACK_HEAD = re.compile(r"(?m)^##+\s*[^\n]*判据回流[^\n]*$")


def _wl_read(path=None):
    """读工作面台账。返回 (rows, bad, err)；bad=[(行号, 原因)]。"""
    p = path or WORKLEDGER
    rows, bad = [], []
    if not os.path.isfile(p):
        return rows, bad, "台账不存在：%s" % p
    for i, ln in enumerate(io.open(p, encoding="utf-8", errors="replace"), 1):
        ln = ln.lstrip("\ufeff")
        if ln.startswith("#") or not ln.strip():
            continue
        c = ln.rstrip("\n").split("\t")
        if len(c) != 8:
            bad.append((i, "列数 %d（应 8；item 里混进 TAB 也会变成这样）" % len(c)))
            continue
        rows.append(dict(line=i, w=c[0].strip(), site=c[1].strip(), date=c[2].strip(),
                         item=c[3].strip(), v=c[4].strip(), a=c[5].strip(),
                         status=c[6].strip(), note=c[7].strip()))
    return rows, bad, None


def _wl_head_sites(path=None):
    p = path or WORKLEDGER
    if not os.path.isfile(p):
        return None
    for ln in io.open(p, encoding="utf-8", errors="replace"):
        m = re.match(r"^#\s*sites:\s*(\d+)", ln)
        if m:
            return int(m.group(1))
    return None


def _wl_refs(s, prefix):
    """解析台账单元格里的编号：支持 `V-595~V-597` 与逗号分隔；`-` 视为空。"""
    s = (s or "").strip()
    if s in ("-", "", "—"):
        return set()
    vs, as_ = _cited(s)
    return vs if prefix == "V" else as_


def _wl_backflow(site_root):
    """从现场报告的「判据回流」小节抽取判据号。

    ★ 只认这一节，**不认全文**（首版按全文比对，一次报出 673 个「未登记」，全是假阳性）：
      报告正文里引用别的判据做背景说明是正常的 —— 如果全文都算，
      这条规则就变成「全包每条判据都必须进台账」，那不是它要管的事。
      本条管的是：**报告自己声明为「本次结论」的那些判据，必须能在台账里找到对应工作单元**。
    """
    out, no_sec = {}, []
    for f in sorted(os.listdir(site_root)):
        if not f.lower().endswith(".md"):
            continue
        txt = io.open(os.path.join(site_root, f), encoding="utf-8", errors="replace").read()
        m = WL_BACK_HEAD.search(txt)
        if not m:
            if "应急响应报告" in f or f.startswith("复盘"):
                no_sec.append(f)
            continue
        nxt = re.search(r"(?m)^##\s", txt[m.end():])
        seg = txt[m.end():m.end() + nxt.start()] if nxt else txt[m.end():]
        vs, _as = _cited(seg)
        if vs:
            out[f] = vs
    return out, no_sec


def workledger_gate(site_root=None, verbose=True):
    rows, bad, err = _wl_read()
    fails, warns = [], []
    ev, ea = _entries()
    docs = _field_docs()
    skv, ska = _cited(io.open(SKILLMD, encoding="utf-8").read())
    covv, cova = {}, {}
    for name, txt in docs.items():
        x, y = _cited(txt)
        for n in x:
            covv.setdefault(n, []).append(name)
        for n in y:
            cova.setdefault(n, []).append(name)
    try:
        cur_v, cur_a = latest_ranges()
    except Exception:
        cur_v, cur_a = None, None

    # WL-01
    if err:
        fails.append(("WL-01", err, "台账是这条链的第一格，缺了就整套失效"))
    for ln, why in bad:
        fails.append(("WL-01", "第 %d 行格式错：%s" % (ln, why), "改成 8 列 TAB 分隔"))

    # WL-02 连号
    nums = []
    for r in rows:
        m = re.match(r"^[Ww]-?(\d+)$", r["w"])
        if not m:
            fails.append(("WL-02", "第 %d 行 W 编号非法：`%s`" % (r["line"], r["w"]),
                          "写成 `W<数字>`，如 W7"))
        else:
            nums.append(int(m.group(1)))
    if nums:
        miss = [n for n in range(1, max(nums) + 1) if n not in nums]
        if miss:
            fails.append(("WL-02", "W 编号缺 %d 个：%s" % (len(miss), ", ".join("W%d" % n for n in miss[:12])),
                          "删行会把分母缩小；要作废请改 status=exempt 并写理由"))

    # WL-03 / 04 / 05
    gaps, naked = [], []
    for r in rows:
        tag = "W%s" % re.sub(r"^[Ww]-?", "", r["w"] or "?")
        if not r["site"] or not r["date"] or not r["item"]:
            fails.append(("WL-03", "%s 第 %d 行 site/date/item 有空值" % (tag, r["line"]), "三项必填"))
        if r["status"] not in WL_STATUS:
            fails.append(("WL-03", "%s status=`%s` 非法" % (tag, r["status"]),
                          "只能是 done / gap / exempt"))
            continue
        if r["status"] == "gap":
            gaps.append((tag, r["site"], r["item"]))
        if r["status"] == "exempt" and len(re.sub(r"\s", "", r["note"])) < 12:
            naked.append(tag)

    if gaps:
        fails.append(("WL-04", "%d 条工作单元仍是 gap（做了没沉淀）：%s"
                      % (len(gaps), "；".join("%s@%s %s" % (t, s, it[:28]) for t, s, it in gaps[:6])),
                      "补判据号后把 status 改 done；确实无判据可挂的，改 exempt 并写清为什么"))
    if naked:
        fails.append(("WL-05", "exempt 但没写理由：%s" % ", ".join(naked[:10]),
                      "理由 <12 字等于给漏沉淀开后门"))

    # WL-06 / 07 编号存在 + 落点
    all_v, all_a = set(), set()
    for r in rows:
        tag = "W%s" % re.sub(r"^[Ww]-?", "", r["w"] or "?")
        vs = _wl_refs(r["v"], "V")
        as_ = _wl_refs(r["a"], "A")
        if not vs and not as_ and r["status"] == "done":
            fails.append(("WL-06", "%s 标 done 却没有判据号" % tag, "要么挂编号，要么改 exempt"))
        for n in sorted(vs):
            all_v.add(n)
            if n not in ev:
                fails.append(("WL-06", "%s 引用了不存在的 V-%d" % (tag, n), "改号残留 / 拼写错"))
                continue
            strict = bool(cur_v) and cur_v[0] <= n <= cur_v[1]
            if not covv.get(n):
                fails.append(("WL-07", "V-%d（%s）在结论库有，但**没有任何现场文档正文引用**" % (n, tag),
                              "补 L2 落点：现场翻到才用得上（归属见 scripts/fv-owner.tsv）"))
            elif strict and n not in skv:
                fails.append(("WL-07", "V-%d（%s）缺 L3：SKILL.md 索引不到" % (n, tag),
                              "本轮新增条目必须三层齐备"))
        for n in sorted(as_):
            all_a.add(n)
            if n not in ea:
                fails.append(("WL-06", "%s 引用了不存在的 A%d" % (tag, n), "改号残留 / 拼写错"))

    # WL-08 真实网段
    ips = []
    for r in rows:
        blob = " ".join(str(r[k]) for k in ("site", "item", "note"))
        for m in WL_IP.finditer(blob):
            if m.group(0) in WL_IP_OK:
                continue
            ips.append("W%s:%s" % (re.sub(r"^[Ww]-?", "", r["w"]), m.group(0)))
    if ips:
        fails.append(("WL-08", "台账里出现 IPv4 字面量 %d 处：%s" % (len(ips), ", ".join(ips[:6])),
                      "site 用代号；包内禁止真实网段"))

    # WL-09 site 覆盖
    sites = {}
    for r in rows:
        if r["site"]:
            sites[r["site"]] = sites.get(r["site"], 0) + 1
    decl = _wl_head_sites()
    if decl is not None and decl != len(sites):
        fails.append(("WL-09", "头部声明 sites=%d，实际 %d 个（%s）"
                      % (decl, len(sites), ", ".join(sorted(sites))),
                      "整场漏登记 / 头部没更新"))
    thin = [s for s, c in sites.items() if c < 2]
    if thin:
        fails.append(("WL-09", "这些 site 只有 1 行（不够拆成工作单元）：%s" % ", ".join(thin),
                      "一个现场至少 2 条，否则等于用一行敷衍整场"))

    # WL-10 双向回流（可选）
    back = []
    if site_root and os.path.isdir(site_root):
        rep, no_sec = _wl_backflow(site_root)
        notin = sorted(set().union(*rep.values()) - all_v) if rep else []
        if notin:
            back = notin
            fails.append(("WL-10", "现场报告「判据回流」节声明了 %d 个判据但台账没登记：%s"
                          % (len(notin), ", ".join("V-%d" % n for n in notin[:10])),
                          "报告已经把它当本次结论在用 ⇒ 这条工作单元漏登记了"))
        if no_sec:
            warns.append(("WL-10", "这些报告没有「判据回流」节，无法比对（老报告可忽略）：%s"
                          % ", ".join(no_sec[:4])))

    # 统计
    orphan = sorted(all_v - set(ev))
    stat = dict(rows=len(rows), sites=len(sites),
                v=len(all_v), a=len(all_a), gap=len(gaps),
                cov=len([n for n in all_v if covv.get(n)]))

    if verbose:
        print("=" * 78)
        print("■ 工作面台账门禁（分母 = 现场做过的每一件事）")
        print("  台账：%s" % (WORKLEDGER if not WORKLEDGER.startswith(os.getcwd()) else "work-ledger.tsv"))
        if err:
            print("  !! %s" % err)
        print("  工作单元 %d 条 · 现场 %d 个%s · 挂到判据 %d 条（V %d / A %d）"
              % (stat["rows"], stat["sites"],
                 ("（头部声明 %d）" % decl) if decl is not None else "", stat["v"] + stat["a"],
                 stat["v"], stat["a"]))
        print("  ── 逐条 ──")
        for r in rows:
            vs = _wl_refs(r["v"], "V")
            as_ = _wl_refs(r["a"], "A")
            refs = ",".join(["V-%d" % n for n in sorted(vs)] + ["A%d" % n for n in sorted(as_)]) or "-"
            mark = {"done": "OK  ", "gap": "GAP ", "exempt": "SKIP"}.get(r["status"], "??  ")
            print("  [%s] %-4s %-9s %-11s %-34s %s"
                  % (mark, r["w"], r["site"], r["date"], r["item"][:32], refs[:44]))
        print("\n  ── 裁决 ──")
        if fails:
            for rid, msg, fix in fails:
                print("     FAIL %-6s %s" % (rid, msg))
                print("            ↳ %s" % fix)
            print("     ⇒ **不通过**（退码 3）：上面每一条都是「现场做了、包里没有」。")
        else:
            print("     PASS 每条工作单元都有判据落点，且落点在现场文档里能被翻到")
        for w in warns:
            print("     提示 %-6s %s" % (w[0], w[1]))
        if all_v:
            print("  判据侧覆盖：台账引用 %d 条中 %d 条已在现场文档接线（%.0f%%）"
                  % (stat["v"], stat["cov"], 100.0 * stat["cov"] / stat["v"]))
        print("  说明：全包共 %d 条 FV，台账只需覆盖**本包做过的靶机现场**，"
              "实验室/设备类判据不进台账不算欠账。" % len(ev))
        print("=" * 78)
    return 3 if fails else 0


WL_SEL_HEAD = "# 自证用台账（内存构造）\n# sites: %d\n"


def workledger_selftest(verbose=True):
    """门禁自证：正例放行，六类反例必须被判 FAIL。"""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="wl_")
    cur_v, cur_a = latest_ranges()
    # 挑一条真实存在、且已被现场文档引用的编号
    ev, ea = _entries()
    docs = _field_docs()
    covv = set()
    for _n, t in docs.items():
        covv |= _cited(t)[0]
    legacy = sorted((covv & ev) - (set(range(cur_v[0], cur_v[1] + 1)) if cur_v else set()))
    if not legacy:
        print("找不到可用于自证的历史编号（现场文档里没引用任何非本轮 FV）"); return 1
    v0 = legacy[0]

    def write(name, body):
        p = os.path.join(tmp, name)
        io.open(p, "w", encoding="utf-8").write(body)
        return p

    def run(p, root=None):
        global WORKLEDGER
        old = WORKLEDGER
        WORKLEDGER = p
        try:
            return workledger_gate(root, verbose=False)
        finally:
            WORKLEDGER = old

    head = "# 自证\n# sites: 1\n"
    ok = head + ("W1\tSITE-X\t2026-01-01\t单元甲\tV-%d\t-\tdone\t\n" % v0
                 + "W2\tSITE-X\t2026-01-01\t单元乙\t-\t-\texempt\t本条确无判据可挂因为是一次性环境探测\n")
    c1 = run(write("ok.tsv", ok)) == 0
    # 反例①：有 gap 行
    b1 = head + ("W1\tSITE-X\t2026-01-01\t单元甲\tV-%d\t-\tdone\t\n" % v0
                 + "W2\tSITE-X\t2026-01-01\t单元乙\t-\t-\tgap\t\n")
    c2 = run(write("gap.tsv", b1)) == 3
    # 反例②：W 跳号
    b2 = head + ("W1\tSITE-X\t2026-01-01\t单元甲\tV-%d\t-\tdone\t\n" % v0
                 + "W3\tSITE-X\t2026-01-01\t单元乙\tV-%d\t-\tdone\t\n" % v0)
    c3 = run(write("skip.tsv", b2)) == 3
    # 反例③：exempt 没理由
    b3 = head + ("W1\tSITE-X\t2026-01-01\t单元甲\tV-%d\t-\tdone\t\n" % v0
                 + "W2\tSITE-X\t2026-01-01\t单元乙\t-\t-\texempt\t无\n")
    c4 = run(write("naked.tsv", b3)) == 3
    # 反例④：引用不存在的编号
    b4 = head + ("W1\tSITE-X\t2026-01-01\t单元甲\tV-999999\t-\tdone\t\n"
                 + "W2\tSITE-X\t2026-01-01\t单元乙\tV-%d\t-\tdone\t\n" % v0)
    c5 = run(write("ghost.tsv", b4)) == 3
    # 反例⑤：真实网段
    b5 = head + ("W1\tSITE-X\t2026-01-01\t单元甲\tV-%d\t-\tdone\t现场 198.51.100.23 实测\n" % v0
                 + "W2\tSITE-X\t2026-01-01\t单元乙\t-\t-\texempt\t本条确无判据可挂因为是一次性环境探测\n")
    c6 = run(write("ip.tsv", b5)) == 3
    # 反例⑥：一个 site 只登记一行
    b6 = head + "W1\tSITE-X\t2026-01-01\t单元甲\tV-%d\t-\tdone\t\n" % v0
    c7 = run(write("thin.tsv", b6)) == 3
    # 反例⑦：列数错（item 里混 TAB）
    b7 = head + ("W1\tSITE-X\t2026-01-01\t单元\t甲\tV-%d\t-\tdone\n" % v0
                 + "W2\tSITE-X\t2026-01-01\t单元乙\t-\t-\texempt\t本条确无判据可挂因为是一次性环境探测\n")
    c8 = run(write("tab.tsv", b7)) == 3
    # 假阳性防护⑨：通配监听 0.0.0.0 / 回环 127.0.0.1 不是「某台机器的地址」，必须放行
    #   （首版真把 `bind 0.0.0.0` 报成了真实网段 —— 仪器误报会让人去改本来对的东西）
    b9 = head + ("W1\tSITE-X\t2026-01-01\t单元甲\tV-%d\t-\tdone\t监听 0.0.0.0 与回环 127.0.0.1 都属正常形态\n" % v0
                 + "W2\tSITE-X\t2026-01-01\t单元乙\t-\t-\texempt\t本条确无判据可挂因为是一次性环境探测\n")
    c9 = run(write("wild.tsv", b9)) == 0
    # 反例⑩：报告「判据回流」节声明了台账没登记的判据 ⇒ 必须 FAIL（这是本条最核心的用法）
    site_d = os.path.join(tmp, "site")
    os.makedirs(site_d, exist_ok=True)
    io.open(os.path.join(site_d, "应急响应报告_X.md"), "w", encoding="utf-8").write(
        "# 报告\n## 一、正文\n这里引用 V-999999 只作背景说明。\n"
        "## 十一、判据回流\n\n| 结论 | 判据 |\n|---|---|\n| 甲 | V-999999 |\n")
    c10 = run(write("ok10.tsv", ok), site_d) == 3
    # 假阳性防护⑪：同一个编号只出现在正文、回流节里没有 ⇒ 不得算未登记
    #   ★ 必须换一个干净目录：同一目录里若还留着 ⑩ 那份报告，仍会被判未登记（首版就栽在这）
    site_d2 = os.path.join(tmp, "site2")
    os.makedirs(site_d2, exist_ok=True)
    io.open(os.path.join(site_d2, "应急响应报告_Y.md"), "w", encoding="utf-8").write(
        "# 报告\n## 一、正文\n这里引用 V-999999 只作背景说明。\n"
        "## 十一、判据回流\n\n| 结论 | 判据 |\n|---|---|\n| 甲 | V-%d |\n" % v0)
    c11 = run(write("ok11.tsv", ok), site_d2) == 0

    res = [("①", "正例（2 条合规单元）应 PASS", c1),
           ("②", "gap 行（做了没沉淀）必须 FAIL", c2),
           ("③", "W 编号跳号必须 FAIL", c3),
           ("④", "exempt 无理由必须 FAIL", c4),
           ("⑤", "引用不存在的 V-999999 必须 FAIL", c5),
           ("⑥", "台账内真实网段必须 FAIL", c6),
           ("⑦", "一个 site 只 1 行必须 FAIL", c7),
           ("⑧", "列数被 TAB 污染必须 FAIL", c8),
           ("⑨", "0.0.0.0 / 127.0.0.1 必须放行（防仪器假阳性）", c9),
           ("⑩", "回流节声明了台账没登记的判据必须 FAIL", c10),
           ("⑪", "正文引用但回流节没声明的，不得算未登记", c11)]
    allok = all(x[2] for x in res)
    if verbose:
        print("=" * 78)
        print("工作面台账门禁 · 自证（11 条：能失败，也不误伤）")
        for tag, what, okk in res:
            print("  %s %-42s %s" % (tag, what, "OK" if okk else "**FAIL**"))
        print("-" * 78)
        print("⇒ %s" % ("自证通过：既能放行、也能抓住七类漏沉淀" if allok
                       else "**自证失败**：门禁本身失效，下面的判定不可信"))
        print("=" * 78)
    return 0 if allok else 1


def sediment_selftest(verbose=True):
    """门禁自证：区间展开 / 案号不误吞 / 能抓出未接线 / 当前包最新区间通过"""
    seg = "V-624~V-627 / A234~A236"
    vs, as_ = _cited(seg)
    c1 = {625, 626} <= vs and {235} <= as_
    # ★ 关键反例：V-2026-0042 不得被当成区间
    bad_v, _ = _cited("案号 V-2026-0042 与 V-632")
    c2 = not (set(range(624, 633)) <= bad_v)
    # ★ 能抓：注入一个不存在的条目，必须判不通过（与版本无关的强证明）
    c3 = sediment_gate((999999, 999999), None, verbose=False) == 3
    # ★ 仪器精度：案号本身不得产出一个假编号（否则反向审计会报假悬空）
    leak_v, _ = _cited("案号 V-2026-0042 与真实 V-632")
    c5 = leak_v == {632}
    # ★ v2.9.24 新增：非实测层豁免必须「带理由才生效」，否则这个机制本身就是后门
    ok_decl = "<!-- no-fv-layer: 框架层 | 本篇是 ATT&CK 映射骨架，不含本包实测判据 -->"
    c6 = NOFV_DECL.search(ok_decl) is not None
    #   反例一：不带理由（只有层级名）
    c7 = NOFV_DECL.search("<!-- no-fv-layer: 框架层 | -->") is None
    #   反例二：不带层级名（只有理由）
    c8 = NOFV_DECL.search("<!-- no-fv-layer: | 我懒得写编号所以声明一下 -->") is None
    #   反例三：声明落在正文深处（超过头部行数）不得生效
    deep = "\n" * (NOFV_HEAD_LINES + 5) + ok_decl
    c9 = NOFV_DECL.search("\n".join(deep.split("\n")[:NOFV_HEAD_LINES])) is None
    # ★ v2.9.25 新增：归属表必须「全覆盖 + 文档名真实存在」。
    #   少了行 -> 有向口径对那条静默失效（退回无向），等于门禁自己开天窗；
    #   写了不存在的文档名 -> 永远判未接线，把欠账数字做假。
    ev2, _ = _entries()
    own2, _s2 = _load_owner()
    miss2 = [n for n in ev2 if n not in own2]
    c10 = not miss2 and bool(own2)
    real_docs = set(os.listdir(REF))
    c11 = bool(own2) and all(v == "-" or v in real_docs for v in own2.values())
    # 当前包最新区间（若声明「无新增」则本项记跳过）
    vr, ar = latest_ranges()
    if vr == (0, 0) or vr is None:
        c4, note = True, "本轮无新增（跳过）"
    else:
        c4 = sediment_gate(vr, ar, verbose=False) == 0
        note = "FV %d~%d" % vr
    # ★ v2.9.89 新增：版本行里的表 A **单号写法**（`新增编号 V-a~b / A288`）必须被显式分支接住。
    #   旧正则要求结尾带区间符 ⇒ 单号匹配失败 ⇒ 静默退回「表 A 281->282 计数反推」⇒ 判成 A282，
    #   而真实新增是 A288 ⇒ **检查了错的编号**（A282 早就沉淀过，于是全绿 —— 假绿，V-740 同族）。
    c12 = False
    try:
        import tempfile
        _d = tempfile.mkdtemp(prefix="rg_rng_")
        _fake = os.path.join(_d, "README.md")
        io.open(_fake, "w", encoding="utf-8").write(
            "| v9.9.9 | 测试行（计数：FV 100->104 / 上界 110->114 / 表 A 281->282；"
            "新增编号 V-111~V-114 / A288；台账 1->2 条） |\n")
        _bak = globals().get("README")
        globals()["README"] = _fake
        try:
            _vr, _ar = latest_ranges()
        finally:
            globals()["README"] = _bak
        c12 = (_ar == (288, 288)) and (_vr == (111, 114))
    except Exception as _e:
        print("     单号区间自证异常：%s" % _e)
    ok = c1 and c2 and c3 and c4 and c5 and c6 and c7 and c8 and c9 and c10 and c11 and c12
    if verbose:
        print("  自证 ① 区间展开（V-624~V-627 含 625/626 · A234~A236 含 235）: %s" % ("OK" if c1 else "FAIL"))
        print("  自证 ② 案号 V-2026-0042 不误吞（不被解析成 42..2026）        : %s" % ("OK" if c2 else "FAIL"))
        print("  自证 ③ 注入不存在条目 V-999999 必须判不通过（能抓）          : %s" % ("OK" if c3 else "FAIL"))
        print("  自证 ④ 当前包最新区间通过（%s）                      : %s"
              % (note, "OK" if c4 else "FAIL"))
        print("  自证 ⑤ 案号不产出假编号（V-2026-0042 只应剩 V-632）          : %s" % ("OK" if c5 else "FAIL"))
        print("  自证 ⑥ 非实测层声明「带理由」应生效                          : %s" % ("OK" if c6 else "FAIL"))
        print("  自证 ⑦ 声明缺理由（仅层级名）不得生效                        : %s" % ("OK" if c7 else "FAIL"))
        print("  自证 ⑧ 声明缺层级名（仅理由）不得生效                        : %s" % ("OK" if c8 else "FAIL"))
        print("  自证 ⑨ 声明落在正文深处（超头部行数）不得生效                : %s" % ("OK" if c9 else "FAIL"))
        print("  自证 ⑩ 归属表覆盖全部 FV 条目%s: %s"
              % ("（缺 %d 条）" % len(miss2) if miss2 else "", "OK" if c10 else "FAIL"))
        print("  自证 ⑪ 归属表文档名均真实存在（否则有向口径判假）            : %s" % ("OK" if c11 else "FAIL"))
        print("  自证 ⑫ 表 A 单号写法（新增编号 … / A288）不得退回计数反推      : %s" % ("OK" if c12 else "FAIL"))
        print("门禁自证：%s" % ("全部通过 ✅" if ok else "存在失败 ❌"))
    return 0 if ok else 1


# ── 跨层回写钩子（v2.9.39）────────────────────────────────────────────────
# ★ 解决的是「基线 → 手册」这一层没人管的问题：条目里写「某文档 §x 明列 ❌」时，
#   作者**知道**该文档还标着未实测，但没有任何流程要求他回去改。
#   机械判据只有一条：**条目宣称某文档还没做 ⇒ 该文档现在还有没有同主题的 ❌ 行**。
WRITEBACK_CLAIM = ("明列 ❌", "标 ❌", "标着 ❌", "仍标", "未实测", "尚未实测", "未做", "列为未", "未覆盖")
WRITEBACK_META = ("回填", "已回改", "滞后", "订正", "已闭环", "封堵", "清单仍写")
WB_STOP = {"实测", "判据", "结论", "条目", "证据", "边界", "取证", "文档", "本节", "方法",
           "环境", "问题", "场景", "能力", "基线", "现场", "注意", "不要", "不能", "没有",
           "一个", "两个", "三个", "什么", "可以", "必须", "需要", "这个", "那个", "是否",
           "以及", "一次", "两种", "三层", "上述", "以下", "其中", "并且", "因此", "所以"}


def _wb_grams(s):
    g = set()
    for run in re.findall(r"[\u4e00-\u9fff]{2,}", s):
        for i in range(len(run) - 1):
            x = run[i:i + 2]
            if x not in WB_STOP:
                g.add(x)
    return g


def _wb_check_entry(title, body, docs, refdir):
    """返回 [(doc, kind, detail)]，kind ∈ 需回改 / 已回改 / 文档缺失。

    ★ 三条硬规矩（都是原型版本踩出来的）：
      ① 陈旧措辞必须**紧跟文件名 30 字内** —— 放宽到 60 字就会把「另一句话里的未实测」算进来；
      ② 含「回填/滞后/订正」的句子是**讲漂移修复本身**的，跳过，否则 V-116 这类条目全变噪声；
      ③ 「文档里有 ❌ 但与本条主题不重叠」直接归「已回改」——语义上就是「同主题的 ❌ 已经没了」，
         **宁可漏报**，不猜。
    """
    blob = title + "\n" + body
    grams = _wb_grams(title)
    out = []
    for m in re.finditer(r"([A-Za-z0-9_\-]+\.md)", blob):
        fn = m.group(1)
        tail = blob[m.end(): m.end() + 30]
        if not any(w in tail for w in WRITEBACK_CLAIM):
            continue
        if any(w in tail for w in WRITEBACK_META):
            continue
        doc_txt = docs.get(fn)
        if doc_txt is None:
            p = os.path.join(refdir, fn)
            if not os.path.isfile(p):
                out.append((fn, "文档缺失", tail.replace("\n", " ")[:80]))
                continue
            doc_txt = io.open(p, encoding="utf-8", errors="replace").read()
            docs[fn] = doc_txt
        hits = [ln.strip() for ln in doc_txt.split("\n")
                if "❌" in ln and re.search(r"(未实测|未覆盖|不可得|未验证)", ln)]
        best = max(hits, key=lambda l: len(grams & _wb_grams(l))) if hits else ""
        ov = len(grams & _wb_grams(best)) if best else 0
        if ov >= 2:
            out.append((fn, "需回改", "%s（与条目共享 %d 词）" % (best[:96], ov)))
        else:
            out.append((fn, "已回改", "文档里已无与本条同主题的 ❌ 行"))
    return out


def _wb_section_text(txt, sec):
    """取节号 `sec` 那一节的正文（到下一个同级或更高级标题为止）。"""
    lines = txt.split("\n")
    level = start = None
    pat = re.compile(r"^(#{2,4})\s*(?:§\s*)?%s(?!\.?\d)" % re.escape(sec))
    for i, ln in enumerate(lines):
        m = pat.match(ln)
        if m:
            level, start = len(m.group(1)), i
            break
    if start is None:
        return None
    end = len(lines)
    for j in range(start + 1, len(lines)):
        m = re.match(r"^(#{2,4})\s", lines[j])
        if m and len(m.group(1)) <= level:
            end = j
            break
    return "\n".join(lines[start:end])


def _wb_by_section(title, body, docs, refdir):
    """节号兜底：条目只写 `§x.y 明列 ❌` 时，按「唯一同名节」定位。"""
    blob = title + "\n" + body
    grams = _wb_grams(title)
    out = []
    for m in re.finditer(r"[§]\s*(\d+(?:\.\d+)*)", blob):
        seg = blob[max(0, m.start() - 25): m.end() + 25]
        if not any(w in seg for w in WRITEBACK_CLAIM):
            continue
        if any(w in seg for w in WRITEBACK_META):
            continue
        sec = m.group(1)
        owns = []
        # ★ 自证会传 refdir=""（用内存里的假文档）⇒ 此时只查 docs，别去 listdir
        names = sorted(docs) if not (refdir and os.path.isdir(refdir)) else \
            sorted(set(docs) | {f for f in os.listdir(refdir) if f.endswith(".md")})
        for fn in names:
            if not fn.endswith(".md"):
                continue
            txt = docs.get(fn)
            if txt is None:
                try:
                    txt = io.open(os.path.join(refdir, fn), encoding="utf-8",
                                  errors="replace").read()
                except OSError:
                    continue
                docs[fn] = txt
            if _wb_section_text(txt, sec) is not None:
                owns.append(fn)
        if len(owns) != 1:
            if len(owns) > 1:
                out.append(("§" + sec, "多义节号", "多个文档都有该节号：%s" % ", ".join(owns[:3])))
            continue
        fn = owns[0]
        sec_txt = _wb_section_text(docs[fn], sec) or ""
        hits = [ln.strip() for ln in sec_txt.split("\n")
                if "❌" in ln and re.search(r"(未实测|未覆盖|不可得|未验证)", ln)]
        if not hits:
            out.append((fn, "已回改", "§%s 已无 ❌ 未实测" % sec))
            continue
        best = max(hits, key=lambda l: len(grams & _wb_grams(l)))
        ov = len(grams & _wb_grams(best))
        if ov >= 2:
            out.append((fn, "需回改", "§%s：%s（共享 %d 词）" % (sec, best[:90], ov)))
        else:
            out.append((fn, "已回改", "§%s 的 ❌ 与本条主题不重叠" % sec))
    return out


def _known_limits_declared():
    """`known-limits.md` 头部声明的条数（`## 汇总（N 条 · M 篇文档）`）。"""
    p = os.path.join(REF, "known-limits.md")
    if not os.path.isfile(p):
        return None, None
    txt = io.open(p, encoding="utf-8", errors="replace").read()
    m = re.search(r"汇总（(\d+) 条 · (\d+) 篇", txt)
    return (int(m.group(1)), int(m.group(2))) if m else (None, None)


def _known_limits_actual():
    """清单**自身**的实际条目数（表体行数），用于与头部声明的「N 条」自洽比对。

    ★★★ v2.9.192 改口径（原实现是「按生成器规则重扫全包再数」）：
      那套做法与 `make_known_limits.py` 天然是**两套口径** —— 生成器还带 SKIP 文件集、
      「历史叙述 / 文体说明」两层过滤和 `clean()` 长度门槛，检查器少哪一层就差几十条。
      实测长期打印「正文 52 条 vs 声明 39 条 ⇒ 需重生成」，红了十几个版本没人管，
      最后变成一句谁都不看的噪音。
      ⇒ 现在只验**自洽性**（声明数 == 表体行数）；「生成物是否过期」交给维护侧 H-40
        （把三个生成物重生成到临时目录**逐字节比对**）—— 那才是能真正抓住过期的仪器。
      两件事分开，各自有唯一的判据，不再互相冒充。
    """
    p = os.path.join(REF, "known-limits.md")
    if not os.path.isfile(p):
        return 0
    lines = io.open(p, encoding="utf-8", errors="replace").read().split("\n")
    n = 0
    in_summary = False
    for i, ln in enumerate(lines):
        s = ln.strip()
        # ★ 2026-11-27：「## 汇总」小节是元信息（性质分布），不是一条边界。
        #   原实现把它的 4 行表体计入 ⇒ 声明 33 vs 实际 37 的永久假警报，
        #   与 v2.9.192 注释里「红了十几个版本没人管」同一失败模式。
        if s.startswith("## "):
            in_summary = "汇总" in s
            continue
        if in_summary or not s.startswith("|"):
            continue
        if re.match(r"^\|[\s:|-]+\|$", s):                      # 分隔行
            continue
        nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
        if re.match(r"^\|[\s:|-]+\|$", nxt):                     # 表头 = 紧跟分隔行的那一行
            continue
        n += 1
    return n


def cross_layer_writeback(verbose=True):
    """`--writeback`：跨层回写钩子（只报告，不阻断）。"""
    fake = {"x-doc.md": "| 图片马能否被执行 | ❌ 未实测 |\n",
            "y-doc.md": "| 图片马能否被执行 | ✅ 已实测 |\n",
            "z-doc.md": "| 打印机驱动 | ❌ 未实测 |\n"}
    a = _wb_check_entry("图片马真被执行的四档阶梯", "此前 `x-doc.md` 明列 ❌", dict(fake), REF)
    b = _wb_check_entry("图片马真被执行的四档阶梯", "此前 `y-doc.md` 明列 ❌", dict(fake), REF)
    c = _wb_check_entry("图片马真被执行的四档阶梯", "此前 `z-doc.md` 明列 ❌", dict(fake), REF)
    got = (a[0][1] if a else "-", b[0][1] if b else "-", c[0][1] if c else "-")
    # ★ 节号兜底自证：假文档里只有 `## 9.9` 一节，条目只给节号不给文件名 ⇒ 必须报红
    fake2 = {"s-doc.md": "## 9.9 边界\n| 图片马能否被执行 | ❌ 未实测 |\n"}
    d = _wb_by_section("图片马真被执行的四档阶梯", "此前 §9.9 明列 ❌", dict(fake2), "")
    got2 = (d[0][1] if d else "-")
    selfok = got == ("需回改", "已回改", "已回改") and got2 == "需回改"

    docs, buckets = {}, {"需回改": [], "已回改": [], "文档缺失": []}
    body_of = {}
    cur, buf = None, []
    _L2 = io.open(FV, encoding="utf-8").read().split("\n")
    for _i2, ln in enumerate(_L2):
        m = re.match(r"^###\s*(V-\d+)\s*(.*)$", ln)
        if m:
            if cur:
                body_of[cur] = "\n".join(buf)
            # ★ v2.9.80 修：两行式标题时 `m.group(2)` 为空，会让所有这类条目挤到同一个空 key 上，
            #   表现为「只有最后一条被检查」。改成「编号行无内容就取下一非空行」。
            _t2 = m.group(2).strip()
            if not _t2:
                _j2 = _i2 + 1
                while _j2 < len(_L2) and not _L2[_j2].strip():
                    _j2 += 1
                if _j2 < len(_L2):
                    _t2 = _L2[_j2].strip()
            cur, buf = _t2, []
        elif ln.startswith("## "):
            if cur:
                body_of[cur] = "\n".join(buf)
                cur, buf = None, []
        elif cur is not None:
            buf.append(ln)
    if cur:
        body_of[cur] = "\n".join(buf)

    for title, body in body_of.items():
        per_entry = _wb_check_entry(title, body, docs, REF)
        # ★ v2.9.40：文件名通道没命中时，再用节号兜底（只写 `§6.6` 而不写文件名的那一类）
        # ★ 同一 (文档, 结论) 不重复报：文件名通道已经报过的，节号通道不再报
        seen = {(fn, kind) for fn, kind, _d in per_entry}
        per_entry = per_entry + [x for x in _wb_by_section(title, body, docs, REF)
                                 if x[1] in ("需回改", "多义节号") and (x[0], x[1]) not in seen]
        for fn, kind, detail in per_entry:
            buckets.setdefault(kind, []).append((title, fn, detail))

    if verbose:
        print("=" * 78)
        print("■ 跨层回写检查（条目宣称「某文档还没做」⇒ 该文档现在是否还标 ❌）")
        print("  钩子自证（文件名 3 条 + 节号 1 条）：%s  文件名 %s / 节号 %s"
              % ("通过" if selfok else "★ 失败 —— 下面的结论不可信", got, got2))
        for k in ("需回改", "文档缺失", "多义节号"):
            print("  【%s】%d 条" % (k, len(buckets[k])))
            for vid, fn, d in buckets[k]:
                print("     %-46s %-40s %s" % (vid[:44], fn, d[:90]))
        print("  已回改 %d 条（条目提过的文档里，已找不到同主题的 ❌ 行）" % len(buckets["已回改"]))
        print("  判读：`需回改` > 0 时，先改文档再发版 —— 它记的是「作者知道却没回去改」这一类欠账。")
    return 0 if selfok else 1


_ENV_PATS = (
    (r"VM1|Server 2019", "Server2019"),
    (r"VM7|Server 2022", "Server2022"),
    (r"VM4|Windows 10", "Win10"),
    (r"VM5|VM6|lab1", "lab1"),
    (r"麒麟|Kylin", "Kylin"),
    (r"[Kk]8s|Kubernetes", "K8s"),
    (r"Kali", "Kali"),
    (r"CentOS|RHEL", "CentOS/RHEL"),
    (r"Ubuntu", "Ubuntu"),
)

_PLAT_PATS = (
    (r"Windows|Win10|Win11|注册表|7045|WMI|AD CS|域控|Sysmon", "Windows"),
    (r"Linux|systemd|内核|KYSEC|SELinux|ext4|bash", "Linux"),
    (r"麒麟|Kylin", "Kylin"),
    (r"[Kk]8s|Kubernetes|容器|云原生|Pod|审计策略", "K8s"),
    (r"邮件|钓鱼|二维码", "Mail"),
)

_OWNER = {}


def _plats(t):
    return {name for pat, name in _PLAT_PATS if re.search(pat, t)}


def _v_owner():
    """判据 -> 承载文档（来自 scripts/fv-owner.tsv）。★ 这是「能力->文档->判据」的连接线。"""
    if _OWNER:
        return _OWNER
    p = os.path.join(SK, "scripts", "fv-owner.tsv")
    try:
        for ln in io.open(p, encoding="utf-8", errors="replace"):
            c = ln.rstrip("\r\n").split("\t")
            if len(c) >= 2 and c[0].strip().isdigit():
                _OWNER[int(c[0])] = c[1].strip()
    except Exception:
        pass
    return _OWNER


def _expand_vids(text, cap=20):
    """从一段文本里抽判据编号，并**展开区间写法**（`V-503 ~ V-506` -> 503..506）。

    ★ 为什么必须展开：能力表里有 `V-503 ~ V-506`、`V-550~V-558` 这类写法，
      直接 findall 只拿到两端，**中间编号静默丢失** —— 统计出来的「支撑判据」会偏少，
      而偏少的后果是「明明有判据的能力显示成空壳」。
    ★ 上限 cap=20：能力表里的区间**干净地分成两组** ——
      真区间跨度 ≤18（最大 A38 的 `V-145~V-163`）；统计档位跨度 49/100/150（全在 A240，
      那是「V-201~250 档未接线 6%」这类**统计描述**，不是支撑判据）。
      设 20 即可分开两者；被挡掉的宽区间由 `_wide_spans()` 单独点名，**不静默丢弃**。
    """
    out = set()
    # ① 双侧写法：V-503 ~ V-506
    for a, b in re.findall(r"V-(\d+)\s*[~～\-–—]\s*V-(\d+)", text):
        # ★ 只认 ~ - – — 作区间；`/` 与 `、` 是**并列**（V-360/V-376 是两条，不是 360~376）
        #   实测：把 `/` 当区间会把 A25 的落点 `V-360/V-376/...` 展开成 360~378 共 19 条
        lo, hi = int(a), int(b)
        if 0 < hi - lo <= cap:
            out |= set(range(lo, hi + 1))
    # ② 省略写法：V-438/439 · V-438~440 · V-438、439（后缀不带 V）
    #    ★ 必须和 `_toolkit-work/make_capability_map.py` 用同一套规则，
    #      否则两个工具对同一份能力表算出的映射边数不一致（实测 379 vs 420）。
    for m in re.finditer(r"V-(\d+)((?:\s*[/、~～]\s*\d+)*)", text):
        out.add(int(m.group(1)))
        tail = m.group(2) or ""
        nums = [int(x) for x in re.findall(r"\d+", tail)]
        if len(nums) == 1 and re.search(r"[~～]", tail):
            lo = int(m.group(1))
            if 0 < nums[0] - lo <= cap:
                out |= set(range(lo, nums[0] + 1))
            else:
                out.update(nums)
        else:
            out.update(nums)
    out |= {int(x) for x in re.findall(r"V-(\d+)", text)}
    return out


def _wide_spans(cap=20):
    """列出能力表里**跨度 > cap** 的区间写法 —— 这些是「统计描述」，不是支撑判据。

    ★ 为什么不静默跳过：`V-201~250 档未接线 6%`（A240）是统计结论，
      `V-422~V-522`（A150）更像笔误。两者都不该算成映射边，但**必须让人看见** ——
      静默丢弃等于把「我不知道这行什么意思」藏起来，而这正是本包反复踩的坑。
    """
    out = []
    try:
        txt = io.open(CB, encoding="utf-8", errors="replace").read()
    except Exception:
        return out
    for ln in txt.splitlines():
        m = re.match(r"^\|\s*A(\d+)\s*\|", ln)
        if not m:
            continue
        for a, b in re.findall(r"V-(\d+)\s*[~～\-–—]\s*V-(\d+)", ln):
            if int(b) - int(a) > cap:
                out.append((int(m.group(1)), int(a), int(b)))
    return out


def _capability_rows():
    """解析能力表 -> [(num, desc, vids, doc)]。

    ★ 读现场文档，不读生成物（`capability-judgment-map.md` 是快照，会过期）。
    ★ 第 4 列「文档」= 能力归属的承载文档，是候选推荐的**主线索**。
    """
    out = []
    try:
        txt = io.open(CB, encoding="utf-8", errors="replace").read()
    except Exception:
        return out
    for ln in txt.split("\n"):
        m = re.match(r"^\|\s*A(\d+)\s*\|(.*)$", ln)
        if not m:
            continue
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        desc = cells[1].replace("**", "") if len(cells) > 1 else ""
        # ★ 第 4 列的写法极不统一：`x.md`（**边界见 §三**）` / 同上（…） / `a.md` §2.3 / `a.md` + `b.md`
        #   直接 strip 反引号会得到带括号和尾随反引号的残串，与 fv-owner 的纯文件名匹配不上 ——
        #   实测 A6/A21 因此被算成「同文档 0 判据」。⇒ 只用正则抓 .md 文件名（可多个）。
        raw = cells[3] if len(cells) > 3 else ""
        docs = re.findall(r"([A-Za-z0-9_\-]+\.md)", raw)
        doc = ",".join(dict.fromkeys(docs))
        vids = sorted(_expand_vids(ln))
        out.append((int(m.group(1)), desc, vids, doc))
    return out


def _v_titles():
    """V 条目 -> (标题, 日期, [环境标签], [平台标签])。环境/平台只从**标题**取。

    ★ v2.9.80 修：两行式标题（`### V-734` 换行再写结论）时标题行为空 ⇒ 日期/环境/平台
      全都取不到，`--capability` 查出来的这批条目会显示「环境未知」。
    """
    out = {}
    try:
        txt = io.open(FV, encoding="utf-8", errors="replace").read()
    except Exception:
        return out
    L = txt.split("\n")
    for i, ln in enumerate(L):
        m = re.match(r"^###\s*V-(\d+)\s*(.*)$", ln)
        if not m:
            continue
        t = m.group(2).strip()
        if not t:                                   # 两行式：标题在下一非空行
            j = i + 1
            while j < len(L) and not L[j].strip():
                j += 1
            if j < len(L):
                t = L[j].strip()
        d = re.search(r"20\d{2}-\d{2}-\d{2}", t)
        envs = [name for pat, name in _ENV_PATS if re.search(pat, t)]
        out[int(m.group(1))] = (t, d.group(0) if d else "", envs, _plats(t))
    return out


def _show_vids(vids, vt):
    """打印判据清单 + 环境分布。环境分布是「要不要重做」的唯一依据。"""
    print("  支撑判据 %d 条（★ 末两列是**作者记录的实测日期/环境**，与你当前环境相同就别重做）：" % len(vids))
    envcnt = {}
    missing = 0
    for vid in vids:
        t, dt, envs, _ = vt.get(vid, ("<条目不存在>", "", [], set()))
        if vid not in vt:
            missing += 1
        for e in envs:
            envcnt[e] = envcnt.get(e, 0) + 1
        print("    V-%-5d %-54s %-11s %s" % (vid, t[:54], dt or "-", "/".join(envs) or "未标"))
    print()
    if envcnt:
        top = sorted(envcnt.items(), key=lambda x: -x[1])
        print("  实测环境分布：%s" % "，".join("%s×%d" % (k, v) for k, v in top))
        print("  ⇒ 当前环境若**已在上面** ⇒ 同环境同版本重做 = 零新信息；")
        print("     确要重做须有**新变量**（新版本/新补丁/新配置），并在记录里写明变的是哪个。")
    else:
        print("  ⚠ 这些判据的标题里**没有环境线索** —— 不代表没做过，只说明作者没记环境。")
        print("     先读条目正文的「实测」段再判断，别直接当成「没做过」。")
    if missing:
        print("  ⚠ 有 %d 条引用在 baseline 里找不到（编号写错或已合并），跑 --coverage 查。" % missing)


def capability_query(q, top=8):
    """`--capability`：按能力编号/关键词，查出它靠哪些判据支撑、那些判据在什么环境验过。"""
    rows = _capability_rows()
    if not rows:
        print("能力表解析失败（capability-boundaries.md 格式变了？）")
        return 1
    vt, own = _v_titles(), _v_owner()
    q = q.strip()

    if re.fullmatch(r"[Aa]?\d+", q):
        num = int(re.sub(r"[Aa]", "", q))
        hit = [r for r in rows if r[0] == num]
        if not hit:
            print("能力表里没有 A%d（现有 A%d–A%d）。" % (num, min(r[0] for r in rows), max(r[0] for r in rows)))
            return 2
    else:
        g, tk = cjk_grams(q), tokens(q)
        sc = []
        for n, d, v, doc in rows:
            s = len(g & cjk_grams(d)) + 2 * len(tk & tokens(d))
            if s:
                sc.append((s, n, d, v, doc))
        sc.sort(key=lambda x: (-x[0], x[1]))
        hit = [(n, d, v, doc) for _, n, d, v, doc in sc[:5]]
        if not hit:
            print("没有能力的描述匹配 `%s`。改用编号：`--capability A2`（或先 --coverage 看清单）。" % q)
            return 2
        print("（关键词匹配到 %d 条能力，按贴合度排序）" % len(hit))

    for n, d, vids, doc in hit:
        print()
        print("=" * 76)
        print("A%d  %s" % (n, d[:160] + ("…" if len(d) > 160 else "")))
        print("     承载文档：%s" % (doc or "（表里未填）"))
        print("=" * 76)
        if vids:
            _show_vids(vids, vt)
            continue

        # ★ 措辞修正（v2.9.53）：这类行**不是空壳**，是「文档级能力」——
        #   能力表第 4 列是「落点」：细粒度能力落到判据编号（A47 -> V-413），
        #   粗粒度能力落到整篇文档（A2 -> windows-persistence-triage.md，该文档有 63 条判据）。
        #   一行塞 63 个编号不可读，所以设计上就不写 —— 编号靠本命令动态展开。
        print("  ○ **文档级能力**：本行落点是整篇文档（不是单条判据），所以「没有编号」是设计如此。")
        cap_p = _plats(d)
        docs = {x for x in doc.split(",") if x}
        same = [(vid, vt[vid]) for vid, dd in own.items() if dd in docs and vid in vt]
        if same:
            same.sort(key=lambda x: -(len(cjk_grams(d) & cjk_grams(x[1][0]))))
            print()
            print("  该文档承载 **%d 条判据**（下面按与描述的词重叠排序，**排序仅供参考，须人读**）：" % len(same))
            for vid, (t, dt, envs, pl) in same[:top]:
                cross = " [跨平台:%s]" % "/".join(sorted(pl - cap_p)) if (cap_p and pl and not (pl & cap_p)) else ""
                print("     V-%-5d %-50s %-11s %s%s" % (vid, t[:50], dt or "-", "/".join(envs) or "未标", cross))
        others = []
        for vid, (t, dt, envs, pl) in vt.items():
            if own.get(vid) in docs:
                continue
            s = len(cjk_grams(d) & cjk_grams(t))
            if s >= 4:
                others.append((s, vid, t, dt, envs, pl))
        others.sort(key=lambda x: (-x[0], x[1]))
        if others:
            print()
            print("  另有跨文档词重叠较高的 %d 条（可能是别的能力的判据，只作补漏）：" % len(others))
            for s, vid, t, dt, envs, pl in others[:4]:
                cross = " [跨平台:%s]" % "/".join(sorted(pl - cap_p)) if (cap_p and pl and not (pl & cap_p)) else ""
                print("     V-%-5d %-50s %-11s %s%s" % (vid, t[:50], dt or "-", "/".join(envs) or "未标", cross))
        if not same and not others:
            print()
            print("  两路都没候选 —— 多半是**流程/法规类能力**（本就不该有判据），")
            print("  这类应在能力表里把状态写成「流程层 · 无实测判据」，而不是留空壳。")
        print()
        print()
        print("  ★ 文档级能力**不需要**把编号写进能力表（那会让一行变成 63 个编号，不可读）；")
        print("    要按编号追溯就用本命令，或查 references/judgment-index.md。")
        print("  ★ 只有「该文档里根本没有这条能力的判据」才是真缺口 —— 那种情况先补判据，再谈挂载。")
    wide = [w for w in _wide_spans() if w[0] in {n for n, _, _, _ in hit}]
    if wide:
        print()
        print("  ⚠ 本次结果里忽略了 %d 处**跨度 >20 的区间写法**（统计描述/笔误，不是支撑判据）：" % len(wide))
        for a, lo, hi in wide:
            print("     A%-4d V-%d~V-%d（跨 %d）" % (a, lo, hi, hi - lo))
        print("     若要让它算边，先改写成逐条列举。")

    return 0


# ===== 报告前入口门禁（V-670）=====
# 背景：2026-10-23 一次 Web 后门应急，首版报告把「Web 日志为 0 字节」当终点，
#       写成「攻击源 IP 无法确定」就交付 —— 攻击链缺第一环，无法闭环。
#       伙伴明确要求：**不能只写在记忆里，要沉淀成门禁，出报告前强制复盘入口是否已定位**。
def entry_gate(path):
    """出报告前的入口门禁：未定位到攻击入口 ⇒ 阻断交付

    判定：
      A 入口已定位：存在「入口结论」且带具体来源（IP / 账户 / 方式词）
      B 或 未定位但已交代：含穷尽说明 + 补偿措施
      两者都不满足 ⇒ FAIL
    另：Kill Chain 表的 Delivery / Exploitation 行不得为 ❌ 或空。
    """
    import io as _io
    import re as _re
    if not os.path.isfile(path):
        print("文件不存在：%s" % path)
        return 1
    t = _io.open(path, encoding="utf-8", errors="replace").read()

    print("=" * 78)
    print("■ 报告前入口门禁（V-670）· %s" % os.path.basename(path))
    print("=" * 78)

    fails = []
    warns = []

    # ---- A. Kill Chain 表两行必须已确认 ----
    kc_ok = True
    for stage in ("Delivery", "Exploitation"):
        m = _re.search(r"^\|[^|\n]*%s[^|\n]*\|([^|\n]*)\|([^|\n]*)\|" % stage, t, _re.M)
        if not m:
            warns.append("未找到 Kill Chain 表的「%s」行（可能是报告格式不同，非阻断）" % stage)
            continue
        cells = (m.group(1) + "|" + m.group(2))
        if ("❌" in cells) or ("否" in cells) or (cells.strip(" |") == ""):
            kc_ok = False
            fails.append("Kill Chain「%s」行未标为已确认" % stage)
    print("  [%s] Kill Chain：Delivery / Exploitation 已确认" % ("PASS" if kc_ok else "FAIL"))

    # ---- B. 入口结论（已定位）----
    IP_RX = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    WAY_RX = _re.compile(r"弱口令|暴力破解|爆破|后台|登录|上传|注入|漏洞|RCE|反序列化|钓鱼|供应链|VPN|暴露|配置错误|第三方")
    ACC_RX = _re.compile(r"账户|账号|用户|account|Hacker|admin", _re.I)

    entry_known = False
    entry_line = ""
    for line in t.split("\n"):
        if _re.search(r"入口结论|入口[:：]|入口已定位|初始访问|入侵入口|突破口|攻击者.{0,6}(从|经|通过)", line):
            has_ip = bool(IP_RX.search(line))
            has_way = bool(WAY_RX.search(line))
            has_acc = bool(ACC_RX.search(line))
            if has_ip and (has_way or has_acc):
                entry_known = True
                entry_line = line.strip()[:100]
                break
    print("  [%s] 入口结论（谁 / 从哪 IP / 什么方式）%s"
          % ("PASS" if entry_known else "FAIL", ("  ← " + entry_line) if entry_line else ""))
    if not entry_known:
        fails.append("没有可判定的入口结论（需同时含 IP 与 方式/账户）")

    # ---- C. 未定位时是否交代清楚 ----
    UNKNOWN_RX = _re.compile(r"无法确定|未能定位|无法定位|入口不明|unknown|未查明|查不到")
    EXHAUST_RX = _re.compile(r"已穷尽|穷尽|追查记录|检索路径|查过|尝试过")
    COMPEN_RX = _re.compile(r"补偿|还打算|后续从|建议从|网络侧|其他主机留存|业务侧")

    unknown_hit = bool(UNKNOWN_RX.search(t))
    exhaust_hit = bool(EXHAUST_RX.search(t))
    compen_hit = bool(COMPEN_RX.search(t))
    if entry_known:
        print("  [PASS] 入口已定位 ⇒ 无需穷尽说明（C 项不适用）")
    elif unknown_hit:
        ok_c = exhaust_hit and compen_hit
        print("  [%s] 未定位但有交代（穷尽路径=%s / 补偿措施=%s）"
              % ("PASS" if ok_c else "FAIL", "有" if exhaust_hit else "无", "有" if compen_hit else "无"))
        if not ok_c:
            fails.append("承认未定位，但没有列穷尽路径与补偿措施")
    else:
        print("  [FAIL] 既没有入口结论，也没有说明为何查不到")
        fails.append("既无入口结论，也无未定位说明")

    print()
    print("  ── 裁决 ──")
    for w in warns:
        print("     提示 %s" % w)
    if fails:
        for f in fails:
            print("     FAIL %s" % f)
        print("     ⇒ **入口未闭环，禁止交付报告。**")
        print("     处理：按 5 条固定路径查（应用数据库账户表 → 文件 mtime → 应用审计 → Web 日志 → 系统审计），")
        print("           或在报告 4.1bis 填「已穷尽哪些路径 + 为何查不到 + 补偿措施」。")
        return 1
    print("     PASS 入口已定位（或未定位但已交代穷尽路径与补偿措施），允许出报告")
    return 0


def _parse_range(s, flag):
    """解析 `--fv 719-719` / `--fv 719` / `--fv A253-A255` / `--fv A253`。

    ★ 2026-10-23 修：原实现 `lo, hi = s.split("-")` 对**单编号**直接抛
    `ValueError: not enough values to unpack` —— 用户传 `--fv 719` 是本轮最常见的用法
    （只沉淀一条新判据），却拿到一整屏 traceback 而不是可读提示。
    ⇒ 单值按 `(n, n)` 处理；仍不可解析时给可读错误并退 1（不抛异常）。
    """
    t = (s or "").strip()
    m = re.match(r"^([A-Za-z]?)(\d+)(?:\s*[-~]\s*([A-Za-z]?)(\d+))?$", t)
    if not m:
        print("参数无法解析：%s %s —— 期望 719 / 719-721 / A253 / A253-A255" % (flag, s))
        raise SystemExit(1)
    lo = int(m.group(2))
    hi = int(m.group(4)) if m.group(4) else lo
    if hi < lo:
        lo, hi = hi, lo
    return lo, hi


def main():
    a = sys.argv[1:]
    if not a:
        print(__doc__); return 1
    if "--selftest" in a:
        return selftest()
    if "--workledger-selftest" in a:
        if not (os.path.isfile(FV) and os.path.isfile(CB)):
            print("找不到 references/ —— 请在专家包内运行。"); return 1
        return workledger_selftest()
    if "--workledger" in a:
        if not (os.path.isfile(FV) and os.path.isfile(CB)):
            print("找不到 references/ —— 请在专家包内运行。"); return 1
        root = None
        env_root = os.environ.get("IR_SITE_ROOT")
        if "--site-root" in a:
            k = a.index("--site-root")
            if k + 1 < len(a):
                root = a[k + 1]
        elif env_root:
            root = env_root
        return workledger_gate(root)
    if "--sediment-selftest" in a:
        if not (os.path.isfile(FV) and os.path.isfile(CB)):
            print("找不到 references/ —— 请在专家包内运行。"); return 1
        return sediment_selftest()
    if "--coverage" in a:
        if not (os.path.isfile(FV) and os.path.isfile(CB)):
            print("找不到 references/ —— 请在专家包内运行。"); return 1
        return coverage_report()
    if "--writeback" in a:
        if not (os.path.isfile(FV) and os.path.isfile(CB)):
            print("找不到 references/ —— 请在专家包内运行。"); return 1
        return cross_layer_writeback()
    if "--capability" in a:
        if not (os.path.isfile(FV) and os.path.isfile(CB)):
            print("找不到 references/ —— 请在专家包内运行。"); return 1
        k = a.index("--capability")
        if k + 1 >= len(a):
            print("用法：python scripts/prework_gate.py --capability A2   # 或 --capability \"Windows 持久化\"")
            return 1
        return capability_query(a[k + 1])
    if "--audit" in a:
        if not (os.path.isfile(FV) and os.path.isfile(CB)):
            print("找不到 references/ —— 请在专家包内运行。"); return 1
        k = a.index("--audit")
        n = 60
        if k + 1 < len(a) and a[k + 1].isdigit():
            n = int(a[k + 1])
        return citation_audit(n)
    if "--entry" in a:
        k = a.index("--entry")
        if k + 1 >= len(a):
            print("用法：python scripts/prework_gate.py --entry <报告.md>")
            return 1
        return entry_gate(a[k + 1])
    if "--sediment" in a:
        if not (os.path.isfile(FV) and os.path.isfile(CB)):
            print("找不到 references/ —— 请在专家包内运行。"); return 1
        fvr = arr = None
        for i, x in enumerate(a):
            if x == "--fv" and i + 1 < len(a):
                lo, hi = _parse_range(a[i + 1], "--fv"); fvr = (lo, hi)
            if x == "--ta" and i + 1 < len(a):
                lo, hi = _parse_range(a[i + 1], "--ta"); arr = (lo, hi)
        return sediment_gate(fvr, arr)
    if not (os.path.isfile(FV) and os.path.isfile(CB)):
        print("找不到 references/ —— 请在专家包内运行（`python scripts/prework_gate.py`）。"); return 1
    rows = load_entries(); idf, docs = build_idf(rows); sem = semaphores(); files = load_fulltext()
    plan = kws = q = None
    i = 0
    while i < len(a):
        if a[i] == "--plan":
            plan = a[i + 1]; i += 2
        elif a[i] == "--kw":
            kws = a[i + 1]; i += 2
        else:
            q = a[i]; i += 1
    items = ([l.strip() for l in io.open(plan, encoding="utf-8").read().split("\n") if l.strip() and not l.startswith("#")]
             if plan else ([" ".join(x.strip() for x in kws.split(","))] if kws else ([q] if q else [])))
    if not items:
        print("缺少查询。"); return 1
    any_hit = False
    for it in items:
        eh, hits, trig, needles = gate_one(it, rows, docs, idf, sem, files)
        print("=" * 78)
        print("■ 待推进：%s" % it[:110])
        if trig:
            print("  同义词触发：%s" % ", ".join(sorted(trig)))
        print("  ① 条目路（FV/CB）命中 %d 条：" % len(eh))
        for s, src, rid, title, where in eh:
            mk = "⚠可能已覆盖" if s >= HIGH else "? 需复核   "
            print("     %.3f %s [%s %-6s] %s" % (s, mk, src, rid, title[:86]))
            print("              └ %s" % where)
        agg = {}
        for rel, ln, a_, txt in hits:
            agg.setdefault((rel, a_), []).append((ln, txt))
        print("  ② 全文路（%s）：%d 处 / %d 个落点" % ("专名命中" if needles else "中文三字词共现", len(hits), len(agg)))
        for (rel, a_), v in sorted(agg.items(), key=lambda x: (-len(x[1]), x[0][0]))[:6]:
            print("     %-30s %-7s ×%-4d  e.g. L%d %s" % (rel, (a_ or "-"), len(v), v[0][0], v[0][1][:72]))
        if eh or hits:
            any_hit = True
        print("  ── 裁决（四选一，写进计划/日志）──")
        print("     [ ] 跳过（已闭环·无推翻目标） [ ] 补强既有条目 [ ] 订正既有条目 [ ] 新变量（写明差异）")
    print("=" * 78)
    print("⇒ %s" % ("**有命中：先判读再动手**（退码 2）" if any_hit else "未命中：可开工（建议再换 1~2 组同义词复跑）"))
    return 2 if any_hit else 0


if __name__ == "__main__":
    sys.exit(main())
