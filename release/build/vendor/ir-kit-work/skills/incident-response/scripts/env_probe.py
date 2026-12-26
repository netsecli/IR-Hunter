# -*- coding: utf-8 -*-
"""使用前置条件自检 · 让任何 agent 在开工前知道「这台机器能做什么、不能做什么」。

★★ 为什么有这个脚本（真实事故）：
  专家包发给其他 agent 后，第一反应是「怎么跑」：
    · 有没有 Python？什么版本？—— 包内脚本要求 3.8+（用了海象运算符）
    · 少了某个第三方库 / 外部命令，哪些能力**直接消失**？—— 文档里没写
    · 宿主 agent 有没有 docx 能力？—— 报告要交 Word，但没人告诉它工具在哪
  结果：agent 只能靠猜，猜错就报「环境不支持」或直接跳过取证。
  ⇒ 前提条件必须是**机器可判**的清单，不是一段说明文字。

★ 三档语义（与包内「降级必须显式」纪律一致）：
    REQUIRED  缺了就跑不起来（Python 版本、标准库）
    RECOMMENDED 缺了对应能力降级，但主流程仍可走（第三方库、取证命令）
    OPTIONAL  缺了只是少一条便利路径（PDF 导出、SVG 转位图）

用法：
  python scripts/env_probe.py                     # 人读报告
  python scripts/env_probe.py --json              # 机器可读
  python scripts/env_probe.py --only runtime,report
  python scripts/env_probe.py --strict            # REQUIRED 缺失也退 5（默认行为）
  python scripts/env_probe.py --selftest          # 自证：能发现缺失、不误判

退出码：0 全部 REQUIRED 通过 · 5 有 REQUIRED 缺失 · 1 用法错误

★ 平台零外链扫描按字面前缀匹配 ⇒ 命名空间/URL 一律不带 "http://" 字面量。
"""
from __future__ import annotations

import argparse
import io
import json
import os
import platform
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
PKG = os.path.dirname(os.path.dirname(SKILL))          # 专家包根（含 skills/）
REF = os.path.join(SKILL, "references")
TPL = os.path.join(SKILL, "templates")
BIN = os.path.join(SKILL, "bin")

MIN_PY = (3, 8)

ST = "PASS"      # 有
MISS = "MISS"    # 无
DEG = "DEGRADED"  # 有但不合规（如版本过低、非静态）
NA = "N/A"       # 不适用 / 无需


def _py_ver():
    return sys.version_info[:3]


def _has_mod(name):
    try:
        __import__(name)
        return True, ""
    except Exception as e:
        return False, str(e)[:60]


def _which(exe):
    return shutil.which(exe)


def _ver(cmd, timeout=8):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout)
        first = (p.stdout or b"").decode("utf-8", "replace").strip().splitlines()
        return (first[0][:60] if first else ""), p.returncode
    except Exception:
        return "", -1


def _host():
    """探测宿主 agent 环境（决定要不要找「宿主技能」）。

    ★ 实测坑：WorkBuddy 系的技能不只在 `~/.workbuddy/skills`，
      内置技能实际落在 `~/.workbuddy/plugins/cache/<vendor>/<pkg>/<ver>/skills` 多层目录下。
      只 listdir 第一层会把「有 docx 技能」误判成「没有」⇒ 误报 DEGRADED。
      ⇒ 按关键字在插件缓存里递归找（限深，避免扫全盘）。
    """
    home = os.path.expanduser("~")
    groups = [
        ("WorkBuddy/CodeBuddy", [os.path.join(home, ".workbuddy", "skills"),
                                 os.path.join(home, ".workbuddy", "plugins", "cache")]),
        ("Claude Code", [os.path.join(home, ".claude", "skills")]),
        ("Codex", [os.path.join(home, ".codex", "skills")]),
    ]
    found = []
    for name, dirs in groups:
        if not any(os.path.isdir(d) for d in dirs):
            continue
        hits = []
        for d in dirs:
            if not os.path.isdir(d):
                continue
            base_depth = d.rstrip("/\\").count(os.sep)
            for root, subdirs, _files in os.walk(d):
                if root.count(os.sep) - base_depth >= 3:
                    subdirs[:] = []
                    continue
                for x in subdirs:
                    lx = x.lower()
                    if any(k in lx for k in ("docx", "office", "sheet", "pptx", "pdf")):
                        hits.append(x)
        found.append((name, dirs[0], sorted(set(hits))))
    return found


# ---------------------------------------------------------------- 检测项
def _c(id_, group, level, title, impact, fix):
    return {"id": id_, "group": group, "level": level, "title": title,
            "impact": impact, "fix": fix}


def _execbit_scan(bin_dir=None, scripts_dir=None, force_posix=None):
    """★ v2.10.90：检查 Linux 落包后的 Unix 执行位（探针必须到达被判定的那一层）。

    真实事故（2026-11-13 · WSL2 Kali / ext4 原生文件系统）：
      zip 内 `bin/linir` 带 0755，但用 `python3 -m zipfile -e` 解压到 ext4 后**全部变成 644**，
      `./bin/linir --help` 直接 Permission denied（rc=126）；
      而当时 `capability_smoke` 12/12 PASS、`env_probe` required_failed=0 —— 两个自检器全绿，
      原因是它们只跑 `.py`、只查「文件在不在」，**从没判过 X_OK**。
      chmod +x 后同一批脚本立刻全部可用 ⇒ 这是探针盲区，不是脚本坏了。
    ⇒ 返回 (checked, missing)；非 POSIX 返回 ([], [])。
    """
    posix = (os.name == "posix") if force_posix is None else force_posix
    if not posix:
        return [], []
    bin_dir = bin_dir or BIN
    scripts_dir = scripts_dir or HERE
    targets = []
    if os.path.isdir(bin_dir):
        p = os.path.join(bin_dir, "linir")
        if os.path.isfile(p):
            targets.append(p)
    if os.path.isdir(scripts_dir):
        targets += [os.path.join(scripts_dir, x) for x in sorted(os.listdir(scripts_dir))
                    if x.endswith(".sh") and os.path.isfile(os.path.join(scripts_dir, x))]
    # ★ 不能用 os.access(p, os.X_OK)：Windows 上它对 644 文件照样返回 True，
    #   且 root 下语义也不同 ⇒ 自证反例会假通过。直接判 st_mode 的三个 x 位。
    def _has_x(p):
        try:
            return bool(os.stat(p).st_mode & 0o111)
        except OSError:
            return False
    missing = [p for p in targets if not _has_x(p)]
    return targets, missing


def checks():
    """返回 [(meta, status, detail)]。"""
    out = []

    # ---- runtime ----
    v = _py_ver()
    ok = v[:2] >= MIN_PY
    out.append((_c("PY-VER", "runtime", "REQUIRED",
                   "Python >= %d.%d" % MIN_PY,
                   "解析器 / 判据检索 / 报告生成 / 各类 .py 工装全部依赖它；"
                   "低于 3.8 会直接 SyntaxError（包内脚本用了海象运算符）",
                   "装 Python 3.8+（推荐 3.10~3.12）；或改用离线工具包自带的 py-runtime"),
                ST if ok else DEG if v[:2] >= (3, 6) else MISS,
                "当前 %s" % ".".join(str(x) for x in v)))

    for mod, why in (("zipfile", "docx 读写与证据打包"),
                     ("xml.etree.ElementTree", "docx/OOXML 与 Windows 事件 XML 解析"),
                     ("sqlite3", "部分浏览器与桌面应用取证数据源"),
                     ("json", "所有 --json 输出"),
                     ("hashlib", "证据哈希（SHA256/MD5）")):
        ok, err = _has_mod(mod)
        out.append((_c("STD-%s" % mod.split(".")[0].upper(), "runtime", "REQUIRED",
                       "标准库 %s" % mod, why, "重装 Python（标准库缺失通常是裁剪版运行时）"),
                    ST if ok else MISS, "可用" if ok else err))

    enc = (sys.stdout.encoding or "").lower()
    out.append((_c("ENC-UTF8", "runtime", "RECOMMENDED",
                   "控制台 UTF-8 输出",
                   "中文判据与报告在 GBK 控制台会乱码/抛 UnicodeEncodeError",
                   "Windows: set PYTHONIOENCODING=utf-8；或 chcp 65001"),
                ST if ("utf" in enc) else DEG, "stdout=%s" % (enc or "?")))

    # ---- 第三方库（按能力）----
    for mod, level, title, impact in (
            ("Evtx", "RECOMMENDED", "pyevtx 模块（import Evtx）",
             "scripts/evtx_query.py 离线解析 .evtx；缺了只能上机用 PowerShell 查"),
            ("paramiko", "RECOMMENDED", "paramiko",
             "scripts/ir_remote_run.py 远程批量执行；缺了只能手工 ssh"),
            ("yara", "OPTIONAL", "yara-python",
             "工具包内 YARA 扫描；缺了 yarascan 会静默 0 命中（不是没恶意，是没在扫）"),
            ("docx", "OPTIONAL", "python-docx（非必需）",
             "本包已自带纯标准库 report_to_docx.py，缺了不影响出 Word")):
        ok, err = _has_mod(mod)
        out.append((_c("MOD-%s" % mod.upper(), "deps", level, title, impact,
                       {"Evtx": "pip install pyevtx（或改用 PowerShell Get-WinEvent）",
                        "paramiko": "pip install paramiko（或退回单机取证）",
                        "yara": "工具包构建时内置 yara-python wheel",
                        "docx": "无需安装：python scripts/report_to_docx.py 即可"}
                       .get(mod, "pip install %s" % mod)),
                    ST if ok else MISS, "可用" if ok else "未安装"))

    # ---- 外部命令 ----
    cmds = [
        ("bash", "RECOMMENDED", "bash", "01-triage.sh / 06-kysec / 08-linir 等 shell 脚本", "Linux/macOS 自带；Windows 用 Git Bash 或 WSL"),
        ("tar", "RECOMMENDED", "tar/gzip", "证据打包、工具箱解包", "Windows 10+ 自带 bsdtar"),
        ("sha256sum", "RECOMMENDED", "sha256sum", "证据链哈希（MANIFEST 校验）", "Windows: certutil -hashfile <f> SHA256"),
        ("file", "OPTIONAL", "file", "判断静态链接/文件类型（busybox、AVML 校验）", "Windows 无原生替代，用 readelf 或人工核对"),
        ("readelf", "OPTIONAL", "readelf", "ELF 静态性判据 INTERP=0", "binutils 包；Windows 用 WSL"),
        ("strings", "OPTIONAL", "strings", "样本轻量分诊、日志二进制提取", "binutils 包"),
        ("ssh", "RECOMMENDED", "ssh", "远程取证与摆渡", "Windows 10+ 自带 OpenSSH 客户端"),
        ("powershell", "RECOMMENDED", "powershell", "全部 .ps1（Windows 侧采集/处置）", "Windows 自带；Linux 用 pwsh 或转 Python 脚本"),
        ("tshark", "OPTIONAL", "tshark", "PCAP 流量回溯（含 TLS SNI/JA3）", "装 Wireshark；缺了流量侧结论只能标「未覆盖」"),
        ("qemu-nbd", "OPTIONAL", "qemu-nbd", "离线挂载 Windows 磁盘（qemu-utils）", "装 qemu-utils；Windows 侧改用取证工具挂载"),
        ("ntfs-3g", "OPTIONAL", "ntfs-3g", "离线读写 NTFS 卷", "装 ntfs-3g"),
        ("hivexsh", "OPTIONAL", "hivexsh", "离线解析注册表 hive", "装 hivex / libhivex-bin"),
        ("kubectl", "OPTIONAL", "kubectl", "K8s 集群侧取证", "按集群版本装 kubectl；缺了只能读节点本地文件"),
        ("docker", "OPTIONAL", "docker", "容器运行时侧取证", "装 docker CLI；缺了读 containerd/docker 目录文件"),
        ("rsvg-convert", "OPTIONAL", "rsvg-convert / inkscape / magick",
         "SVG 转位图（Word 旧版显示更稳）", "缺了 report_to_docx 仍会嵌 SVG，但旧版 Word 显示为空框"),
    ]
    for exe, level, title, impact, fix in cmds:
        p = _which(exe)
        if p:
            # ★ ssh 只认 -V（`--version` 会返回 "unknown option" 并被当成版本号串）
            if exe == "ssh":
                dv, rc = _ver(["ssh", "-V"])
            elif exe in ("tar", "docker", "kubectl"):
                dv, rc = _ver([exe, "--version"])
            else:
                dv = ""
            out.append((_c("CMD-%s" % exe.upper(), "tools", level, title, impact, fix),
                        ST, dv or p))
        else:
            out.append((_c("CMD-%s" % exe.upper(), "tools", level, title, impact, fix),
                        MISS, "未找到"))

    # ---- 包内资产 ----
    linir = os.path.join(BIN, "linir")
    if os.path.isfile(linir):
        size = os.path.getsize(linir)
        ex = os.access(linir, os.X_OK)
        out.append((_c("PKG-LINIR", "package", "RECOMMENDED", "bin/linir 三维分诊二进制",
                       "08-linir-triage.sh 的第 0 层分诊", "从包内重新解压；Linux 上 chmod +x"),
                    ST if ex else DEG, "%d 字节 · 可执行=%s" % (size, ex)))
    else:
        out.append((_c("PKG-LINIR", "package", "RECOMMENDED", "bin/linir 三维分诊二进制",
                       "08-linir-triage.sh 的第 0 层分诊", "从包内重新解压（L3 完整档才带二进制）"),
                    MISS, "缺失"))

    # ★ v2.10.90：Linux 落包执行位 —— REQUIRED，缺了现场取证全跑不了
    #   （Windows 无 Unix 执行位概念，标 PASS 并在 detail 写明不适用，不制造假失败）
    _eb_meta = _c("PKG-EXECBIT", "package", "REQUIRED",
                  "Linux 落包可执行位（bin/linir + scripts/*.sh）",
                  "zip 内带 0755 ≠ 解压后有执行位；缺 X_OK 时 ./bin/linir 直接 rc=126，"
                  "Linux 三维分诊与全部 .sh 采集脚本都跑不了（v2.10.90 实测事故）",
                  "在 skills/incident-response/ 下执行：chmod +x bin/linir scripts/*.sh")
    if os.name == "posix":
        _checked, _missing = _execbit_scan()
        out.append((_eb_meta, MISS if _missing else ST,
                    "已检 %d 个 · 缺执行位 %d 个%s" % (
                        len(_checked), len(_missing),
                        "：" + ", ".join(os.path.basename(x) for x in _missing[:4])
                        if _missing else "")))
    else:
        out.append((_eb_meta, ST,
                    "不适用：Windows 无 Unix 执行位（POSIX 落包时本项会真判 X_OK）"))

    bb = os.path.join(BIN, "busybox")
    out.append((_c("PKG-BUSYBOX", "package", "OPTIONAL", "bin/busybox 静态二进制（不随包）",
                   "01-triage.sh 的双通道交叉验证（防 ps/netstat 被 rootkit 替换）；"
                   "缺了采集仍完整，仅该段 0 行",
                   "按 references/ir-kit-bootstrap.md §〇之三 三步补件："
                   "取静态且架构一致的 busybox → file 须含 statically linked → "
                   "放进 <包根>/bin/busybox（★ 放 /usr/bin 无效）"),
                ST if os.path.isfile(bb) else MISS,
                "在位" if os.path.isfile(bb) else "未补件（属预期，需使用者自补）"))

    n_scripts = len([x for x in os.listdir(HERE) if not x.startswith(".")])
    n_ref = len([x for x in os.listdir(REF) if x.endswith(".md")]) if os.path.isdir(REF) else 0
    n_tpl = len([x for x in os.listdir(TPL) if x.endswith(".md")]) if os.path.isdir(TPL) else 0
    out.append((_c("PKG-ASSETS", "package", "REQUIRED", "包内脚本/判据/模板齐全",
                   "缺件会让检索与报告模板失效（L1/L2 档本就不含脚本，属档位差异）",
                   "确认拿到的是 L3 完整档；重新解压不要只拷部分目录"),
                ST if (n_scripts > 40 and n_ref > 50 and n_tpl >= 10) else DEG,
                "scripts %d · references %d · templates %d" % (n_scripts, n_ref, n_tpl)))

    # ---- 报告交付（本次重点）----
    r2d = os.path.join(HERE, "report_to_docx.py")
    out.append((_c("RPT-DOCX", "report", "REQUIRED", "Word 交付链路 report_to_docx.py",
                   "正式报告必须交 .docx；没有它只能交 Markdown，"
                   "而 report_gate 的 G-11/G-12 全程无对象可检（本包真实事故）",
                   "确认 scripts/report_to_docx.py 存在；缺了从包内重新解压"),
                ST if os.path.isfile(r2d) else MISS,
                "在位" if os.path.isfile(r2d) else "缺失"))

    rg = os.path.join(HERE, "report_gate.py")
    out.append((_c("RPT-GATE", "report", "REQUIRED", "报告门禁 report_gate.py",
                   "交付前必跑：缺图/缺图源/无 docx 图/图无连线一律不得交付",
                   "确认 scripts/report_gate.py 存在"),
                ST if os.path.isfile(rg) else MISS, "在位" if os.path.isfile(rg) else "缺失"))

    dg = os.path.join(HERE, "delivery_gate.py")
    out.append((_c("RPT-DELIVERY", "report", "REQUIRED", "统一交付门禁 delivery_gate.py",
                   "★ 全场景排查：11 个现场收尾脚本对 report_gate 的真实调用数为 0；"
                   "缺它则报告写完不会自动拦缺图，也不会留 gate_result.json 运行痕迹",
                   "确认 scripts/delivery_gate.py 存在；report_to_docx.py 会自动调用它"),
                ST if os.path.isfile(dg) else MISS,
                "在位（由 report_to_docx 自动调用）" if os.path.isfile(dg) else "缺失"))

    # ★ 与 report_to_docx.py 共用同一套「真转探针」判定，避免两处口径漂移：
    #   Windows 的 convert.exe 同名坑、fitz 同名异包坑，都靠真转一次最小 SVG 排除。
    conv_name = "无"
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        from report_to_docx import _svg_converter_name
        conv_name = _svg_converter_name()
    except Exception:
        pass
    out.append((_c("RPT-SVG2PNG", "report", "OPTIONAL", "SVG -> 位图 转换器",
                   "有则 docx 里的图在旧版 Word 也能显示；无则按 SVG 原样嵌入"
                   "（Word 2019+/365、WPS 可显示）并显式告警",
                   "装 PyMuPDF / cairosvg / rsvg-convert / inkscape；或直接提供同名 .png"),
                ST if conv_name != "无" else MISS,
                conv_name if conv_name != "无" else "无（已按显式降级处理）"))

    soffice = _which("soffice") or _which("libreoffice")
    wps = False
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, r"KWPS.Application\CLSID"):
                wps = True
        except Exception:
            pass
    pdf_backend = soffice or ("WPS COM（KWPS.Application）" if wps else "")
    out.append((_c("RPT-PDF", "report", "OPTIONAL", "docx -> PDF（soffice / WPS）",
                   "客户要 PDF 时用；缺了可先交 docx 由对方转换",
                   "装 LibreOffice；或用已装 WPS 直接另存为 PDF；或交 docx 由客户侧转换"),
                ST if pdf_backend else MISS, pdf_backend or "未安装"))

    # ---- 宿主 agent 能力 ----
    hosts = _host()
    if hosts:
        for name, d, skills in hosts:
            has_docx = any("docx" in s.lower() or "office" in s.lower() for s in skills)
            out.append((_c("HOST-%s" % name.split("/")[0].upper(), "host", "OPTIONAL",
                           "宿主技能环境：%s" % name,
                           "有 docx/office 类技能时可用其做高级排版；"
                           "没有也不影响 —— 用 report_to_docx.py 出 Word",
                           "无需安装；两条路二选一，见 SKILL.md「报告交付」"),
                        ST if has_docx else DEG,
                        "技能目录 %s（%d 个，docx 类=%s）" % (d, len(skills), has_docx)))
    else:
        out.append((_c("HOST-UNKNOWN", "host", "OPTIONAL", "宿主 agent 环境",
                       "未识别到已知技能目录 ⇒ 一律使用包内 report_to_docx.py 出 Word，"
                       "不要假设有 docx 技能",
                       "无需处理；这是「非 WorkBuddy 宿主」的正常形态"),
                    NA, "未识别（按纯 Python 环境处理）"))

    # ---- 离线工具包（已有专章，这里只做存在性提示）----
    kit_hint = os.environ.get("IR_KIT_HOME", "")
    out.append((_c("KIT-BODY", "offline", "OPTIONAL", "离线工具包本体（ir-kit v24+）",
                   "内存镜像结构化分析 / 符号表生成 / YARA / aarch64 分析链；"
                   "★ 不随包分发，需自行构建",
                   "见 references/ir-kit-bootstrap.md（三个前提：准备机联网 / 架构一致 / 提前备战）"),
                ST if kit_hint and os.path.isdir(kit_hint) else MISS,
                kit_hint or "未配置（IR_KIT_HOME 未设，属预期）"))
    return out


# ---------------------------------------------------------------- 输出
LEVEL_ORDER = {"REQUIRED": 0, "RECOMMENDED": 1, "OPTIONAL": 2}
ST_ORDER = {"MISS": 0, "DEGRADED": 1, "PASS": 2, "N/A": 3}


def report(rows, as_json=False, only=None):
    if only:
        rows = [r for r in rows if r[0]["group"] in only]
    req_fail = [r for r in rows if r[0]["level"] == "REQUIRED" and r[1] in (MISS, DEG)]

    if as_json:
        doc = {"python": platform.python_version(),
               "os": platform.platform(),
               "checks": [dict(m, status=s, detail=d) for m, s, d in rows],
               "required_failed": [m["id"] for m, s, d in req_fail],
               "verdict": "FAIL" if req_fail else "PASS"}
        print(json.dumps(doc, ensure_ascii=False, indent=2))
        return 0 if not req_fail else 5

    print("=" * 78)
    print("应急响应专家包 · 使用前置条件自检")
    print("=" * 78)
    print("环境：Python %s · %s" % (platform.python_version(), platform.platform()[:60]))
    print("口径：REQUIRED=缺了跑不起来 · RECOMMENDED=对应能力降级 · OPTIONAL=少一条便利路径")
    print()

    groups = {}
    for m, s, d in rows:
        groups.setdefault(m["group"], []).append((m, s, d))
    gname = {"runtime": "运行时", "deps": "第三方库", "tools": "外部命令",
             "package": "包内资产", "report": "报告交付", "host": "宿主 agent",
             "offline": "离线工具包"}
    for g in ("runtime", "deps", "tools", "package", "report", "host", "offline"):
        if g not in groups:
            continue
        items = sorted(groups[g], key=lambda x: (LEVEL_ORDER[x[0]["level"]], ST_ORDER[x[1]]))
        bad = [x for x in items if x[1] in (MISS, DEG)]
        print("── %s（%d 项，异常 %d）%s" % (gname[g], len(items), len(bad), "─" * 20))
        for m, s, d in items:
            mark = {"PASS": "[ ok ]", "MISS": "[MISS]", "DEGRADED": "[DEG ]", "N/A": "[ -- ]"}[s]
            print("  %s %-9s %-26s %s" % (mark, m["level"], m["title"], d))
        print()

    hard = [x for x in rows if x[0]["level"] in ("MISS", "DEG")]
    print("-" * 78)
    if req_fail:
        print("⇒ **REQUIRED 未通过 %d 项，不能开工**：" % len(req_fail))
        for m, s, d in req_fail:
            print("   · %s %s —— %s" % (m["id"], m["title"], d))
            print("     影响：%s" % m["impact"])
            print("     处置：%s" % m["fix"])
        return 5

    print("⇒ REQUIRED 全部通过（%d 项）。" % len([x for x in rows if x[0]["level"] == "REQUIRED"]))
    rec_miss = [x for x in rows if x[0]["level"] == "RECOMMENDED" and x[1] in (MISS, DEG)]
    if rec_miss:
        print("   ★ 但有 %d 项 RECOMMENDED 缺失 —— 对应能力**降级**，"
              "在报告里必须如实标注「未覆盖」，不得当作已覆盖：" % len(rec_miss))
        for m, s, d in rec_miss:
            print("     · %s：%s（缺→ %s）" % (m["id"], m["title"], m["impact"].split("；")[0]))
    else:
        print("   RECOMMENDED 也无缺失。")
    print()
    print("下一步：python scripts/capability_smoke.py    # 冒烟自证，全绿才进现场")
    return 0


def selftest():
    """自证：① 缺项必须被发现 ② 齐全时不得误报 REQUIRED 失败。"""
    ok = True
    print("=" * 78)
    print("前置条件自检器 · 自证")
    print("=" * 78)

    fake = [(_c("T-1", "tools", "REQUIRED", "必然缺失的命令", "无", "无"), MISS, "未找到")]
    fail = [r for r in fake if r[0]["level"] == "REQUIRED" and r[1] == MISS]
    print("① 缺失项必须被计入 REQUIRED 失败：%s" % ("PASS" if fail else "FAIL"))
    ok = ok and bool(fail)

    real = checks()
    req = [r for r in real if r[0]["level"] == "REQUIRED"]
    bad = [r for r in req if r[1] in (MISS, DEG)]
    # 当前这台机器必须能通过 REQUIRED（否则自证本身没意义）
    print("② 本机 REQUIRED 项（%d）应通过：%s" % (len(req), "PASS" if not bad else "FAIL"))
    if bad:
        ok = False
        for m, s, d in bad:
            print("     -", m["id"], d)
            if m["id"] == "PKG-EXECBIT":
                print("       ★ 这是环境真缺陷（不是检查器故障）⇒ 按提示修复：", m["fix"])

    # ③ 同一个 id 不得重复（防止清单抄重）
    ids = [m["id"] for m, s, d in real]
    dup = {x for x in ids if ids.count(x) > 1}
    print("③ 检测项 id 无重复：%s%s" % ("PASS" if not dup else "FAIL",
                                   "" if not dup else "（%s）" % ",".join(dup)))
    ok = ok and not dup

    # ④ 每条都必须写明影响与处置（否则等于给了个"缺了"却不知怎么办）
    empty = [m for m, s, d in real if not m["impact"].strip() or not m["fix"].strip()]
    print("④ 每条都写明影响与处置：%s" % ("PASS" if not empty else "FAIL"))
    ok = ok and not empty

    # ⑤ ★ v2.10.90：检查器自己也要被检查 —— 无执行位必须被判缺失，
    #     否则又会出现「自检全绿但 ./bin/linir rc=126」的探针盲区
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        fb, fs = os.path.join(td, "bin"), os.path.join(td, "scripts")
        os.makedirs(fb)
        os.makedirs(fs)
        p1, p2 = os.path.join(fb, "linir"), os.path.join(fs, "01.sh")
        for p in (p1, p2):
            with open(p, "wb") as f:
                f.write(b"x")
            os.chmod(p, 0o644)
        _, miss = _execbit_scan(fb, fs, force_posix=True)
        ok5 = (p1 in miss and p2 in miss)
    print("⑤ 无执行位必须被判缺失（反例，含 linir 与 .sh）：%s"
          % ("PASS" if ok5 else "FAIL"))
    ok = ok and ok5

    print("-" * 78)
    print("⇒ %s" % ("自证通过" if ok else "**自证失败**：检查器本身有问题"))
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="应急响应专家包 · 使用前置条件自检")
    ap.add_argument("--json", action="store_true", help="机器可读输出")
    ap.add_argument("--only", default="", help="只看某几组：runtime,deps,tools,package,report,host,offline")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    only = set(x.strip() for x in a.only.split(",") if x.strip()) or None
    return report(checks(), a.json, only)


if __name__ == "__main__":
    sys.exit(main())
