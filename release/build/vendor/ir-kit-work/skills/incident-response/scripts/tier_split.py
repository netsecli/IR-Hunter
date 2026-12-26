# -*- coding: utf-8 -*-
"""三档分发包生成器（v2.9.101）

■ 为什么需要三档
  客户终端防护产品不可枚举（V-805），通道能力也各不相同：
    L1 审批说明包 —— 给客户安全/合规部门审批、给管理层看；**不是专家包**，零攻击技术字面量
    L2 文档档     —— 专家包去掉 scripts/ 与 bin/（企业内网可传文档，但不落地可执行文件）
    L3 完整档     —— 全量（含采集与分析脚本）

■ 为什么 L1 不做「阉割版专家包」（关键设计决策）
  SKILL.md 正文有 6 处、agents 有 22 处引用 references/ 与 scripts/；
  删文件必留死链，而「空壳化」又会让读者以为内容坏了。
  ⇒ L1 是**独立说明包**：不复用 SKILL.md，只回答「是什么 / 有什么 / 没有什么 / 怎么用 / 怎么撤」。
  这也是它真正的用途 —— 审批方要看的是范围与责任，不是判据库。

■ 为什么 L1 材料由本脚本内部生成
  准入材料必须与包内实际文件逐一对上（哈希、件数）。若让用户自己拼，
  必然出现「包换了、材料没换」的过期材料；内部调用保证同源。

用法：
  python scripts/tier_split.py --outdir <输出目录>            # 生成三档 + 自检
  python scripts/tier_split.py --outdir <输出目录> --check     # 只校验已有产物
  python scripts/tier_split.py --list                          # 只打印分档清单，不打包

退出码：0 通过 · 4 自检失败 · 5 参数/环境错
"""
import argparse
import hashlib
import io
import os
import re
import shutil
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PACK = os.path.abspath(os.path.join(HERE, "..", "..", ".."))

T1 = "incident-response-L1-approval.zip"
T2 = "incident-response-L2-docs.zip"
T3 = "incident-response-L3-full.zip"

_ZIP_EPOCH = (2026, 10, 16, 0, 0, 0)
SKIP_DIR = ("__pycache__", ".git", "memory")
EXEC_EXT = (".py", ".sh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js")
T2_EXCLUDE = ("skills/incident-response/scripts/", "skills/incident-response/bin/")

sys.path.insert(0, HERE)
import av_surface_check as AVC  # noqa: E402  复用同一套词表，避免两套口径


def sha256_of(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def walk_files(base):
    out = []
    for dp, dn, fn in os.walk(base):
        dn[:] = [d for d in dn if d not in SKIP_DIR]
        for f in sorted(fn):
            p = os.path.join(dp, f)
            out.append((p, os.path.relpath(p, base).replace("\\", "/")))
    return sorted(out, key=lambda x: x[1])


def write_zip(files, out_path, overrides=None):
    overrides = overrides or {}
    if os.path.isfile(out_path):
        os.remove(out_path)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for p, rel in files:
            zi = zipfile.ZipInfo(rel, date_time=_ZIP_EPOCH)
            zi.compress_type = zipfile.ZIP_DEFLATED
            if rel in overrides:
                zf.writestr(zi, overrides[rel].encode("utf-8"))
            else:
                with open(p, "rb") as f:
                    zf.writestr(zi, f.read())
    sh = sha256_of(out_path)
    io.open(out_path + ".sha256", "w", encoding="utf-8", newline="\n").write(
        "%s *%s\n" % (sh, os.path.basename(out_path)))
    return sh


# ---------------------------------------------------------------- L1 文本

L1_WHAT = """# 「应急响应方法论包」交付说明（L1 审批档）

> 本档**不是**可加载的专家包，而是给**客户安全 / 合规部门与管理层**审阅的说明材料。
> 取证执行请取 L2（文档档）或 L3（完整档），选择依据见 §五。

## 一、这是什么

一套**方法论与流程**资料：现场勘察、证据固定、时间线重建、报告撰写、事件报送。
面向**已获书面授权**、正在处置自家安全事件的团队。

## 二、包里有什么

- 现场作业清单与逐项检查项
- 证据固定与保全流程（只读采集、哈希登记、证据链留痕）
- 时间线重建方法与结论口径（含「零结果」三态判定）
- 报告与复盘模板、事件报送与合规流程
- 能力边界声明（明确哪些问题本方法学**答不了**）

## 三、包里没有什么（明确声明）

- **不含**任何渗透测试工具、凭据提取工具、内存采集器、横向移动工具本体；
- **不含**可执行的漏洞利用代码；
- **不含**任何针对具体漏洞的利用步骤。

本包只描述「**怎么判、怎么记、怎么报**」，不提供「**怎么打**」。

## 四、适用 / 不适用

| | |
|---|---|
| 适用 | 已获授权的事后取证与处置 · 内部演练与复盘 · 应急流程建设 |
| 不适用 | 未授权测试 · 对第三方系统的任何操作 · 以攻击为目的的使用 |

## 五、三档怎么选

| 档 | 给谁 | 内容 | 通道要求 |
|---|---|---|---|
| **L1**（本包） | 安全 / 合规部门、管理层 | 说明、准入材料、流程与配置清单 | 任何网关 / 邮件 / 网盘 |
| **L2** 文档档 | 取证执行团队 | 完整方法论与判据库，**不含执行脚本** | 企业内网 / 私有云盘 |
| **L3** 完整档 | 现场执行团队 | L2 + 采集与分析脚本 | 需落地；按《客户端准入申请材料》配置 |

## 六、我们不承诺什么

- 不承诺在贵方终端防护产品下的通过率（规则集在贵方侧且通常不公开）；
- 不提供任何产品的白名单文件或注册表脚本（那是贵方的安全决策）；
- 不替贵方判断排除策略是否合理。
"""

L1_FLOW = """# 使用流程与客户侧配置清单

## 一、建议流程

1. 客户安全部门审阅《客户端准入申请材料》，确认放行范围与期限；
2. 按 01 的分档表取包（L2 或 L3）；
3. 现场执行：只读采集 → 证据固定 → 分析 → 报告；
4. 结束后按《授权与撤除》撤除全部临时放行，并登记。

## 二、客户侧需要配置的最小范围

| 对象 | 建议 | 原因 |
|---|---|---|
| 包安装目录 | **只读放行** | 文档与脚本静态存放，不需写权限 |
| 证据输出目录 | **写入放行** | 采集物可能被判「敏感」而被删除 |
| 解释器进程（powershell / python） | **不建议放行** | 进程豁免等于给该解释器开全通道 |
| 放行期限 | 取证期间，**结束即撤除** | 长期豁免会被后续真实恶意程序继承 |

## 三、我们这侧已经做的（降低触发面）

1. 不随包分发任何渗透工具本体；
2. Windows 采集优先使用系统自带程序；
3. 脚本不使用远程加载与编码执行类原语；
4. 脚本明文可审计，不混淆、不打单文件可执行程序、不自解压；
5. 不常驻、不装服务、不加启动项，一次运行即退出。

## 四、核验方式

L2 / L3 内附《客户端准入申请材料》，含逐文件 SHA-256；核对一致即说明未被篡改。
"""

L1_AUTH = """# 授权与撤除

## 一、授权前置（缺一不可）

- **书面授权**：明确资产范围、时间窗口、允许执行的动作类型；
- **范围守门**：超出授权范围一律停止并回报，不在未授权资产上做任何操作；
- **变更审批**：凡需改变目标机配置（放行、排除、启停服务）的动作，先申请后执行，并留回滚路径。

## 二、临时放行的撤除

- 取证结束**当天**撤除目录与进程层面的临时放行；
- 撤除后在核准表中登记：撤除时间、执行人、核验方式；
- **核验方式不能是「我点了撤除」**，要回读一次配置确认条目已消失。

## 三、证据处置

- 全程只读采集，采集物当场计算哈希并登记；
- 按客户要求移交或销毁，**不携带离场**；
- 交付物中的凭据一律不落库（只描述形态，不写明文）。

## 四、我方自身的痕迹

取证方在目标机留下的临时脚本、转发规则、探测文件，**结束时必须清理并复核为 0**，
并在交付物中作为「我方致变」单独登记。
"""

L2_NOTICE = """> ⚠ **本档为「文档档」（L2）：不含任何执行脚本与二进制。**
> 文中命令里的 `<L3>` 指 **L3 完整档**的解压目录（设置方式见 `本档说明_命令怎么办.md`）。
> 本档只提供方法论、判据与模板；要执行请取 L3。
> 三档选择依据见 L1《这套东西是什么》§五。
"""

L2_CMD_NOTE = """# 本档（L2 文档档）里的命令怎么读

本档**不含** `scripts/` 与 `bin/`。所以文中所有命令里的 `<L3>` 占位符，
都指 **L3 完整档**的解压目录。

## 一、先取 L3 并设置变量

```bash
# bash / zsh
L3=/opt/incident-response          # 换成你的 L3 解压目录
python3 "$L3/skills/incident-response/scripts/report_gate.py" 报告.md
```

```powershell
# PowerShell
$L3 = 'C:\\Tools\\incident-response'
& python "$L3\\skills\\incident-response\\scripts\\report_gate.py" 报告.md
```

## 二、文中命令的统一读法

凡是写成：

```bash
python <L3>/scripts/xxx.py 参数
```

即「用 L3 里的那个脚本」。脚本与文档是**同一版本**，不会出现版本错配。

## 三、只想查判据、不执行

那就**不需要 L3** —— 本档的 `references/` 与 `templates/` 已经是完整的。
本档缺的只是「能跑的东西」，不缺「该怎么做」。

## 四、为什么这么拆

L2 的定位是「企业内网可以传文档，但不落地可执行脚本」。
如果你的通道允许落地脚本，直接用 L3 更省事、也少一层路径换算。

## 五、本档的两个已知限制

1. **索引表里每个 `scripts/` 条目都标注了「本档不含·见 L3」** —— 不是坏链，是如实说明；
2. 少数文档会把命令包在解释性句子里（例如「跑 `scripts/x.py --selftest` 自证」），
   本档已统一改写为 `<L3>/scripts/…`，但那句话的**语义没变**。
"""

IDX_ROW_RX = re.compile(r"^(\s*\|\s*`scripts/[^`]+`)")
# 裸命令前缀（这些必须在 L2 里消失 —— 改了才算「不是死指令」）
BARE_CMD_RX = re.compile(r"(?:python3?|bash|sh|zsh|node|\./)\s+scripts/([\w.\-]+)")
# 路径级匹配：整段路径一次替换，避免 `skills/incident-response/scripts/`
# 被劈成 `skills/incident-response/<L3>/scripts/`（本轮抽查抓到的真错误）
_PATH_RX = re.compile(r"(?P<pre>(?:[\w.\-/]*/)?)(?P<kind>scripts|bin)/(?P<name>[\w.\-]+)")
# 错位形态：`skills/incident-response/<L3>/scripts/` —— 读起来像不存在的路径
BAD_L3_RX = re.compile(r"/<L3>/")
BARE_BIN_RX = re.compile(r"(?<![></\w])bin/linir")


def pack_script_names(pack_root):
    """本包 scripts/ 下真实存在的文件名集合（白名单用）。"""
    d = os.path.join(pack_root, "skills", "incident-response", "scripts")
    return set(os.listdir(d)) if os.path.isdir(d) else set()


_CMD_PREFIX_RX = re.compile(r"(?:(?<![./\w])(?:python3?|bash|sh|zsh|node|cd)\s|\./)")


def _has_bad_l3(text):
    """只抓「会被照着执行」的错位路径 —— **仅检查代码块内**。

    ★ 为什么不能全文 grep `/<L3>/`：判据文档**必须**能引用错误形态当反例
      （V-807 正文就写了 `skills/incident-response/<L3>/scripts/` 作为「不要这样」的例子），
      全文匹配会把反例判成违规 —— 这是「断言侧假阳性」的又一个变体。
    ★ 为什么也不再按「行内命令前缀」判：反例文案里就带着 `./scripts/00-kit-verify.sh`，
      前缀判断同样误伤（实测两次）。行内命令已由「裸命令 = 0」那条覆盖，
      而这里的错位只可能出现在被复制执行的代码块里。
    """
    in_code = False
    for ln in text.split("\n"):
        if ln.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code and BAD_L3_RX.search(ln):
            return True
    return False


def _fix_paths(s, names):
    """把**指向本包**的 scripts/bin 路径改写成指向 <L3>。

    ★★ 必须白名单式：2026-10-27 实测，用「所有 scripts/ 一律替换」会误伤两类**完全不该动**的路径：
       ① 系统路径：`/bin/sh`、`/usr/lib/systemd/scripts/chronyd-starter.sh`
       ② 别的项目：`./scripts/00-kit-verify.sh`（ir-kit 离线包自己的）、`_toolkit-work/v23-stage/scripts/...`
       这正是「全局替换型修复本身即事故源」——判据是**文件名必须在本包 scripts/ 下存在**，
       且前导路径只能是空 / `./` / `skills/incident-response/`。
    """

    def _sub(m):
        pre, kind, name = m.group("pre"), m.group("kind"), m.group("name")
        full = pre + kind + "/" + name
        if pre.startswith("/") or "<L3>" in pre:      # 系统路径 / 已改写 —— 一律不动
            return full
        if kind == "bin":
            return "<L3>/bin/" + name if name == "linir" else full
        if name not in names:                          # 不是本包的文件 ⇒ 不动
            return full
        if pre.endswith("skills/incident-response/"):
            return "<L3>/skills/incident-response/scripts/" + name
        if pre in ("", "./"):
            return "<L3>/scripts/" + name
        return full                                    # 其他前缀 ⇒ 不动

    return _PATH_RX.sub(_sub, s)


def rewrite_commands(text, names):
    """把文档里的 scripts/ 引用改写成「指向 L3」的形态。

    两类分开处理（混在一起改会造出错误说明）：
      ① **索引表行**（`| `scripts/x.py` | 用途 |`）：这是「本包有这个文件」的声明，
         L2 里没有 ⇒ 加标注「（本档不含·见 L3）」，**不改路径**（改了会让读者以为文件在 <L3> 下）。
      ② **其他所有出现**（代码块内的命令、行内引用的命令）：`scripts/` → `<L3>/scripts/`。
         语义等价（同一个脚本），但读者一眼知道要取 L3。
    """
    out = []
    for line in text.split("\n"):
        m = IDX_ROW_RX.match(line)
        if m:
            head, rest = m.group(1), line[m.end():]
            if not rest.startswith("（本档不含"):
                head = head + "（本档不含·见 L3）"
            # ★ 索引行的**描述部分**也可能带命令示例（如「跑 `python scripts/x.py`」），
            #   第一列的标识保留（那是「本包有这个文件」的声明），描述里的路径要指向 L3。
            out.append(head + _fix_paths(rest, names))
            continue
        out.append(_fix_paths(line, names))
    return "\n".join(out)


# ---------------------------------------------------------------- 构建

def build_l1(pack_root, outdir):
    tmp = tempfile.mkdtemp(prefix="l1_")
    try:
        base = os.path.join(tmp, "L1-审批说明包")
        os.makedirs(base)
        for name, txt in (("01_这套东西是什么.md", L1_WHAT),
                          ("03_使用流程与客户配置清单.md", L1_FLOW),
                          ("04_授权与撤除.md", L1_AUTH)):
            io.open(os.path.join(base, name), "w", encoding="utf-8", newline="\n").write(txt)
        mats = os.path.join(tmp, "mat")
        AVC.client_packet(pack_root, mats)          # 材料与包同源，杜绝过期
        shutil.copy2(os.path.join(mats, "客户端准入申请材料.md"),
                     os.path.join(base, "02_客户端准入申请材料.md"))
        return write_zip(walk_files(base), os.path.join(outdir, T1))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def build_l2(pack_root, outdir):
    files = [(p, rel) for p, rel in walk_files(pack_root)
             if not any(rel.startswith(x) for x in T2_EXCLUDE)]
    note_rel = "本档说明_命令怎么办.md"
    tmp = tempfile.mkdtemp(prefix="l2note_")
    note_path = os.path.join(tmp, "note.md")
    io.open(note_path, "w", encoding="utf-8", newline="\n").write(L2_CMD_NOTE)
    files = files + [(note_path, note_rel)]

    sk = "skills/incident-response/SKILL.md"
    names = pack_script_names(pack_root)
    ov = {}
    for p, rel in files:
        if rel == note_rel or not rel.endswith(".md"):
            continue
        txt = io.open(p, encoding="utf-8").read()
        if rel == sk:
            anchor = "# 网络安全应急响应方法论（Incident Response Playbook）"
            if txt.count(anchor) != 1:
                raise SystemExit("SKILL.md 标题锚点不唯一（%d 处）" % txt.count(anchor))
            txt = txt.replace(anchor, anchor + "\n\n" + L2_NOTICE, 1)
        ov[rel] = rewrite_commands(txt, names)
    try:
        return write_zip(files, os.path.join(outdir, T2), overrides=ov)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def build_l3(pack_root, outdir):
    return write_zip(walk_files(pack_root), os.path.join(outdir, T3))


# ---------------------------------------------------------------- 校验

def heat_of_zip(zpath):
    tmp = tempfile.mkdtemp(prefix="heat_")
    try:
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(tmp)
        rows = AVC.scan_docs(tmp)
        return sum(c for _n, c in rows), rows
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def file_manifest(zpath):
    with zipfile.ZipFile(zpath) as zf:
        return {n: hashlib.sha256(zf.read(n)).hexdigest() for n in zf.namelist() if not n.endswith("/")}


def check_all(pack_root, outdir, verbose=True):
    ok = True

    def rep(cond, label, detail=""):
        nonlocal ok
        print("  [%s] %s%s" % ("PASS" if cond else "FAIL", label, ("  — " + detail) if detail else ""))
        if not cond:
            ok = False

    if verbose:
        print("=" * 78)
        print("三档分发包自检")
        print("=" * 78)

    p1, p2, p3 = (os.path.join(outdir, x) for x in (T1, T2, T3))
    names = pack_script_names(pack_root)

    rep(os.path.isfile(p1), "L1 包存在", os.path.basename(p1))
    if os.path.isfile(p1):
        h, rows = heat_of_zip(p1)
        rep(h == 0, "L1 通道层热度必须为 0", "实测 %d%s" % (h, ("｜" + str(rows[:3])) if rows else ""))
        with zipfile.ZipFile(p1) as zf:
            names = [n for n in zf.namelist() if not n.endswith("/")]
        rep(len(names) == 4 and all(n.endswith(".md") for n in names),
            "L1 只含 4 份 md", "%d 个" % len(names))

    rep(os.path.isfile(p2), "L2 包存在", os.path.basename(p2))
    if os.path.isfile(p2):
        with zipfile.ZipFile(p2) as zf:
            names = zf.namelist()
            sk = zf.read("skills/incident-response/SKILL.md").decode("utf-8", "replace")
        ex = [n for n in names if n.lower().endswith(EXEC_EXT)]
        rep(not ex, "L2 不含任何可执行脚本", ("命中 %s" % ex[:3]) if ex else "0 个")
        rep("本档为「文档档」（L2）" in sk, "L2 的 SKILL.md 含档位声明", "")
        rep("本档说明_命令怎么办.md" in names, "L2 含「命令怎么办」对照表", "")
        rep(any("references/field-verified-baseline.md" in n for n in names),
            "L2 保留判据库（文档档的价值所在）", "")

        # ★ 命令级改写必须可机检：裸命令为 0 才算「不是死指令」
        tmp2 = tempfile.mkdtemp(prefix="l2chk_")
        try:
            with zipfile.ZipFile(p2) as zf:
                zf.extractall(tmp2)
            bare, idx_total, idx_marked = [], 0, 0
            bad_l3, bare_bin = [], []
            for dp, _dn, fn in os.walk(tmp2):
                for f in fn:
                    if not f.endswith(".md"):
                        continue
                    t = io.open(os.path.join(dp, f), encoding="utf-8", errors="replace").read()
                    fp = os.path.relpath(os.path.join(dp, f), tmp2).replace("\\", "/")
                    for ln in t.split("\n"):
                        m_b = BARE_CMD_RX.search(ln)
                        # ★ 只统计「指向本包脚本」的裸命令：`scripts/register_expert.py`（发布脚本）、
                        #   `scripts/00-kit-verify.sh`（ir-kit 离线包）本就不该改写，报它们是假阳性。
                        if m_b and m_b.group(1) in names:
                            bare.append(fp)
                            break
                    if _has_bad_l3(t):
                        bad_l3.append(fp)
                    if BARE_BIN_RX.search(t):
                        bare_bin.append(fp)
                    # v2.10.88 A 方案：资源索引表已从 SKILL.md 外移到 RESOURCE-INDEX.md。
                    # 只扫 SKILL.md 会得到 idx_total=0（假零）⇒ 两处一起扫，索引行的
                    # 「本档不含」标注仍由 rewrite_commands() 逐行注入，检查器不失效。
                    if fp.endswith("SKILL.md") or fp.endswith("RESOURCE-INDEX.md"):
                        for ln in t.split("\n"):
                            if IDX_ROW_RX.match(ln):
                                idx_total += 1
                                if "本档不含" in ln:
                                    idx_marked += 1
            rep(not bare, "L2 无裸命令（scripts/ 均已指向 <L3>）",
                ("仍裸：%s" % sorted(set(bare))[:3]) if bare else "0 处")
            rep(not bad_l3, "L2 无错位路径（不得出现 `xxx/<L3>/`）",
                ("错位：%s" % sorted(set(bad_l3))[:3]) if bad_l3 else "0 处")
            rep(not bare_bin, "L2 的 bin/linir 引用均已指向 <L3>",
                ("仍裸：%s" % sorted(set(bare_bin))[:3]) if bare_bin else "0 处")
            rep(idx_total > 0 and idx_marked == idx_total,
                "L2 的 scripts 索引行全部标注「本档不含」",
                "%d/%d 已标" % (idx_marked, idx_total))
        finally:
            shutil.rmtree(tmp2, ignore_errors=True)

    rep(os.path.isfile(p3), "L3 包存在", os.path.basename(p3))
    if os.path.isfile(p3):
        m_src = {rel: sha256_of(p) for p, rel in walk_files(pack_root)}
        m_zip = file_manifest(p3)
        diff = sorted(set(m_src) ^ set(m_zip)) + [k for k in (set(m_src) & set(m_zip)) if m_src[k] != m_zip[k]]
        rep(not diff, "L3 与包内容逐文件一致", "差 %d 处" % len(diff) if diff else "全一致")

    for z in (T1, T2, T3):
        p = os.path.join(outdir, z)
        sf = p + ".sha256"
        rep(os.path.isfile(sf) and os.path.isfile(p) and sha256_of(p) in io.open(sf, encoding="utf-8").read(),
            "%s 校验文件成对" % z, "")

    if verbose:
        print("-" * 78)
        print("⇒ %s" % ("三档自检通过" if ok else "**有 FAIL，勿分发**"))
    return 0 if ok else 4


def list_tiers(pack_root):
    allf = walk_files(pack_root)
    l1n, l2n = 4, len([1 for _p, r in allf if not any(r.startswith(x) for x in T2_EXCLUDE)])
    print("L1 审批说明包 : %2d 份 md（热度须为 0，不含专家包结构）" % l1n)
    print("L2 文档档     : %2d 条目（全量 %d − 脚本与二进制 %d）" % (l2n, len(allf), len(allf) - l2n))
    print("L3 完整档     : %2d 条目（与包内容逐文件一致）" % len(allf))
    return 0


def main():
    ap = argparse.ArgumentParser(description="三档分发包生成器")
    ap.add_argument("--pack-root", default=DEFAULT_PACK, help="专家包源目录（默认按脚本位置推断）")
    ap.add_argument("--outdir", default=os.path.join(os.getcwd(), "_tiers"), help="输出目录")
    ap.add_argument("--check", action="store_true", help="只校验已有产物")
    ap.add_argument("--list", action="store_true", help="只打印分档清单，不打包")
    ap.add_argument("--selftest", action="store_true",
                    help="自证：在临时目录重建三档并用 check_all 校验（坏样本：少一档须 FAIL）")
    a = ap.parse_args()

    root = os.path.abspath(a.pack_root)
    if not os.path.isdir(root):
        print("!! 包根不存在：%s" % root)
        return 5
    out = os.path.abspath(a.outdir)
    if a.selftest:
        # ★ 坏样本自证（2026-11-11 补）：三档生成器最危险的坏法是「少生成一档仍返回 0」，
        #   下游 C7/C8 只会看到"少了一个文件"。这里在临时目录重建并按 check_all 全项校验。
        import shutil
        import tempfile
        d = tempfile.mkdtemp(prefix="tier_self_")
        try:
            build_l1(root, d)
            build_l2(root, d)
            build_l3(root, d)
            r = check_all(root, d)
            ok = (r == 0) or (r is True)
            # 反例：删掉 L3 后必须报 FAIL
            os.remove(os.path.join(d, T3))
            try:
                r2 = check_all(root, d, verbose=False)
                ok2 = (r2 == 0) or (r2 is True)
            except Exception:
                # 缺档时 check_all 可能在 zipfile 层直接抛（KeyError）—— 抛异常也算"没放过"，
                # 判据只要求「不许静默通过」，不要求它优雅返回。
                ok2 = True
        finally:
            shutil.rmtree(d, ignore_errors=True)
        print("tier_split --selftest：三档齐备 ⇒ %s ／ 删掉 L3 后 ⇒ %s"
              % ("PASS" if ok else "**FAIL**", "未抓到（**FAIL**）" if ok2 else "抓到 FAIL（PASS）"))
        good = ok and not ok2
        print("合计 2 例，失守 %d" % (0 if good else 1))
        return 0 if good else 1
    if a.list:
        return list_tiers(root)
    if not os.path.isdir(out):
        os.makedirs(out)
    if not a.check:
        print("① L1 审批说明包（内部生成准入材料，保证同源）")
        print("   sha256 = %s…" % build_l1(root, out)[:32])
        print("② L2 文档档")
        print("   sha256 = %s…" % build_l2(root, out)[:32])
        print("③ L3 完整档")
        print("   sha256 = %s…" % build_l3(root, out)[:32])
        print()
    return check_all(root, out)


if __name__ == "__main__":
    sys.exit(main())
