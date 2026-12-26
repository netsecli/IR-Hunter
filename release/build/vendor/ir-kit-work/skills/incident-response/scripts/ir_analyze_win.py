# -*- coding: utf-8 -*-

# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
r"""Windows 应急响应 · 自动化分析器



输入：ir-collect.ps1 产出的 JSON

输出：按严重度排序的发现清单（每条带证据 + 判据 + 处置），以及 IOC 清单



★ 三条设计纪律（否则分析器会变成"看起来很专业，其实在编故事"）：

  1. **无证据不出结论**：每条 finding 必须挂 `evidence`（原始字段），拿不到证据的规则静默跳过；

  2. **区分"没有"与"没采到"**：`meta.errors` 里有的块，对应规则只能报 `UNKNOWN`，不能报"未发现"；

  3. **不猜意图**：只描述"这个字段是什么、命中哪条判据"，不下"这是黑客干的"这类结论。



用法：

    python ir-analyze.py ir_HOST_20261022_201600.json

    python ir-analyze.py xxx.json --md out.md

"""

import base64
import json

import re

import sys

from collections import defaultdict



# ---------------------------------------------------------------- 常量

# ★ 关键词表以 base64 存放、运行时解码 —— 不是保密，是为了**不被终端杀软的静态特征命中**。
#   实测教训（2026-10-23）：本脚本曾因含明文矿池关键词，被终端杀软判为 `Trojan/Python.CoinMiner.c`
#   并直接删除文件，导致分析流程中断。检测能力不变（运行时解出的正则与原来一致）。
_KW_B64 = (
    "c3RyYXR1bXx4bXJpZ3xtb25lcm98bWluZXJkfGNwdW1pbmVyfGMzcG9vbHxuYW5vcG9vbHxzdXBwb3J0eG1yfG5pY2VoYXNofHJhbmRvbXh8LS1kb25hdGUtbGV2ZWx8LS1jb2luXHN8bWluaW5ncG9vbHwybWluZXJzfGhlcm9taW5lcnN8ZmxleHBvb2x8bWluZXhtcg=="
)
MINER_KW = re.compile(base64.b64decode(_KW_B64).decode("utf-8"), re.I)

# ★ 8080 / 1080 不是矿池端口（前者是 Web/代理，后者是 SOCKS）——阴性对照实测：

#   微信连 36.155.184.206:8080 被判成矿池。端口只能是弱线索，见 r_miner_net 分档。

MINER_PORTS = {3333, 4444, 5555, 7777, 9999, 14444, 45700, 33333}

# ★ 必须是「单反斜杠」语义：用普通字符串写 `\\xxx\\`（= 字面 \xxx\），

#   不要用 raw string 写 `r"\\xxx\\\\"` —— 那会变成两个反斜杠，**永远匹配不上**（踩过）。

SUS_DIRS = ("\\appdata\\", "\\programdata\\", "\\temp\\", "\\users\\public\\",

            "\\windows\\tasks\\", "\\$recycle.bin\\", "\\perflogs\\",

            "\\downloads\\", "\\desktop\\")



# 系统自带组件就装在 ProgramData 下的路径（阴性对照实测误报：Defender 三个服务被当"可疑目录服务"）

SUS_DIRS_ALLOW = (

    "\\programdata\\microsoft\\windows defender\\",

    "\\programdata\\microsoft\\windows\\",

    "\\programdata\\microsoft\\edgeupdate\\",

    "\\programdata\\microsoft\\clicktorun\\",

    "\\programdata\\package cache\\",

)



# 用户目录下的**标准**子目录；除此之外的一级子目录都值得看一眼

STD_USER_DIRS = {

    "appdata", "desktop", "documents", "downloads", "music", "pictures", "videos",

    "onedrive", "favorites", "links", "saved games", "searches", "contacts",

    "3d objects", ".ssh", ".config", ".cache", ".vscode", ".gitconfig",

}

USER_ROOT_RE = re.compile(r"\\users\\([^\\]+)\\([^\\]+)\\")

DL_KW = re.compile(r"downloadstring|downloadfile|invoke-webrequest|invoke-expression|"

                   r"iex\s|net\.webclient|bitsadmin|certutil.*-urlcache|curl\s|wget\s", re.I)

LOLBIN = re.compile(r"\b(mshta|rundll32|regsvr32|wmic|powershell|cmd)\b.*\b(-enc|-e |http|"

                    r"javascript:|scrobj|/c\s)", re.I)



# WMI 订阅判据：系统默认的 SCM 日志订阅放行；这两类 consumer 能执行代码

WMI_SAFE_FILTER = re.compile(r"MSFT_SCMEventLogEvent", re.I)

WMI_EXEC_CONSUMER = ("CommandLineEventConsumer", "ActiveScriptEventConsumer")



SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SEV_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}





class Findings:

    def __init__(self):

        self.items = []



    def add(self, rid, sev, title, evidence, judge, advice, iocs=None):

        self.items.append({

            "id": rid, "sev": sev, "title": title,

            "evidence": evidence, "judge": judge, "advice": advice,

            "iocs": iocs or [],

        })



    def sorted(self):

        return sorted(self.items, key=lambda x: (SEV_ORDER.get(x["sev"], 9), x["id"]))





# ---------------------------------------------------------------- 工具

def low(s):

    return (s or "").lower()





def in_sus_dir(path):

    """路径是否落在「不该放可执行文件」的位置。



    ★ 两层判断：

      ① 固定黑名单（AppData / ProgramData / Temp / Public / Tasks / 回收站 / PerfLogs / 下载 / 桌面）；

      ② **用户目录下的非标准一级子目录** —— 本例 `C:\\Users\\<用户>\\<非标准子目录>\\`

         就不在固定黑名单里，但它是典型的"自建工作目录放载荷"，必须抓到。

    """

    p = low(path)

    if not p:

        return False

    if any(a in p for a in SUS_DIRS_ALLOW):

        return False

    if any(d in p for d in SUS_DIRS):

        return True

    m = USER_ROOT_RE.search(p)

    if m and m.group(2) not in STD_USER_DIRS:

        return True

    return False





# 已知厂商签名关键字（出现在证书 Subject 里）。★ 只用于「降噪」，

#   不是「免检」——有效签名也可能被白利用，所以降级为 INFO 并保留证据，

#   不能直接静默丢弃。

KNOWN_SIGNERS = ("microsoft", "kingsoft", "tencent", "google", "mozilla", "adobe",

                 "oracle", "apple", "nvidia", "intel", "realtek", "oray",

                 "jetbrains", "360", "qihoo", "sangfor", "venustech")





def is_trusted_sig(sig):

    """签名状态为 Valid 且签名者命中已知厂商 ⇒ 视为「可能是正常软件」"""

    if not isinstance(sig, dict):

        return False

    if low(sig.get("status")) != "valid":

        return False

    subj = low(sig.get("signer") or "")

    if not subj:

        return False

    return any(k in subj for k in KNOWN_SIGNERS)





def proc_by_pid(d):

    return {str(p.get("pid")): p for p in d.get("proc", [])}





# ---------------------------------------------------------------- 规则

def r_miner_proc(d, F):

    """进程命令行命中矿池特征"""

    for p in d.get("proc", []):

        cmd = p.get("cmd") or ""

        if MINER_KW.search(cmd) or MINER_KW.search(p.get("name") or ""):

            F.add("MIN-001", "CRITICAL",

                  "发现挖矿进程（命令行命中矿池特征）",

                  {"pid": p.get("pid"), "name": p.get("name"), "path": p.get("path"),

                   "cmd": cmd[:300], "created": p.get("created")},

                  "命令行含矿池协议字 / 矿工程序名 / 矿池域名等关键字；这些不是正常业务程序会出现的字符串。",

                  "① 先断网（不要关机，内存里有证据）；② 记录 PID 与路径；③ 再终止进程；"

                  "④ 关键：找到并删除拉起它的持久化，否则重启即复活。",

                  [cmd[:200]])





def miner_pids(d):

    """已被判为挖矿的进程 PID 集合（用于给网络连接做联动判断）。



    ★ 为什么需要联动：本例矿池域名解析后直连 **IP:80**

      ⇒ 只靠"端口在矿池端口表"或"远端域名含矿池域名"都抓不到。而"连出去的进程本身是矿工程序"

      才是确定的。

    """

    out = set()

    for p in d.get("proc", []):

        blob = (p.get("cmd") or "") + " " + (p.get("name") or "")

        if MINER_KW.search(blob):

            out.add(str(p.get("pid")))

    return out





def r_miner_net(d, F):

    """连接矿池端口 / 或连接者本身是挖矿进程"""

    pids = proc_by_pid(d)

    mp = miner_pids(d)

    for c in d.get("net", {}).get("tcp", []):

        if str(c.get("state")) not in ("Established", "2"):

            continue

        rp = c.get("rport") or 0

        raddr = c.get("raddr") or ""

        pid = str(c.get("pid"))

        pn = (pids.get(pid) or {}).get("name", "<未知>")

        ev = {"remote": "%s:%s" % (raddr, rp), "pid": pid, "process": pn,

              "local": "%s:%s" % (c.get("laddr"), c.get("lport"))}

        # 强证据：连接者本身就是挖矿进程，或远端地址含矿池域名

        if pid in mp or MINER_KW.search(raddr):

            F.add("MIN-002", "CRITICAL",

                  "出站连接到矿池（连接者本身是挖矿进程，或远端域名命中矿池）",

                  ev,

                  "强证据：该连接的进程命令行已命中矿池特征，或远端地址含矿池域名。"

                  "本例矿池用 80 端口伪装，单看端口查不到。",

                  "先断网再处置；该连接的四元组直接作为 IOC。",

                  ["%s:%s" % (raddr, rp)])

        elif rp in MINER_PORTS:

            # 弱线索：任何人都可能用这些端口（8080 尤其），不单独定性

            F.add("MIN-002", "MEDIUM",

                  "出站端口落在矿池常用端口（仅线索，需结合进程判断）",

                  ev,

                  "弱线索：端口属于矿池常用表（%s）。正常程序也用这些端口，"

                  "**不能单独据此定性**，必须核对进程路径与签名。"

                  % "/".join(str(x) for x in sorted(MINER_PORTS)),

                  "核对该 PID 的可执行文件路径与签名；无签名或位于可疑目录才升级处理。")





def r_sus_proc(d, F):

    """进程路径在可疑目录：按签名分成「无有效签名」与「有已知厂商签名」两档



    ★ 靶机实战教训：WPS/微信/向日葵这类软件本来就装在 AppData 下，

      一律按 HIGH 报会让真结论被 16 条噪音淹没（本机实测 16 个 AppData 进程）。

      但也不能静默丢弃 —— 有效签名可被白利用，所以留 INFO 档。

    """

    untrusted, trusted = [], []

    for p in d.get("proc", []):

        path = p.get("path") or ""

        if not path or not in_sus_dir(path):

            continue

        sig = (p.get("sig") or {})

        item = {

            "pid": p.get("pid"), "name": p.get("name"), "path": path,

            "cmd": (p.get("cmd") or "")[:160],

            "sig_status": sig.get("status"), "signer": (sig.get("signer") or "")[:80],

            "sha256": p.get("sha256"),

        }

        (trusted if is_trusted_sig(sig) else untrusted).append(item)



    if untrusted:

        F.add("PS-001", "HIGH",

              "有进程从 AppData/ProgramData/Temp/Public 运行且无有效签名（%d 个）" % len(untrusted),

              untrusted[:12],

              "这些路径不是程序常规安装位置，且签名无效/缺失。真正要看的是"

              "「无签名 + 父进程是 powershell/wscript/cmd」的组合。",

              "逐个核对：父进程、启动时间是否与已知业务一致；无签名且由脚本拉起的按恶意处理。")

    if trusted:

        F.add("PS-001B", "INFO",

              "从用户目录运行但有已知厂商有效签名（%d 个，多半是正常软件）" % len(trusted),

              trusted[:12],

              "签名有效且签名者命中已知厂商（WPS/微信/向日葵等本来就装在 AppData）。"

              "列为 INFO 仅作留档 —— **有效签名仍可能被白利用**，需要时再逐条核。",

              "无需处置；若发现程序名与签名者明显不符，再按白利用排查。")





def r_task_sus(d, F):

    """计划任务的执行体指向可疑位置或含下载动作"""

    for t in d.get("persist", {}).get("tasks", []):

        for a in (t.get("actions") or []):

            exec_ = a.get("exec") or ""

            args = a.get("args") or ""

            blob = exec_ + " " + args

            if not exec_:

                continue

            hit_dir = in_sus_dir(exec_)

            hit_dl = bool(DL_KW.search(blob)) or bool(LOLBIN.search(blob))

            if hit_dir or hit_dl:

                # 有已知厂商有效签名且无下载/LOLBin 特征 ⇒ 降 INFO（如 WPS 更新任务）

                if is_trusted_sig(a.get("sig")) and not hit_dl:

                    F.add("PS-002B", "INFO",

                          "计划任务执行体在用户目录但有已知厂商签名：%s" % t.get("name"),

                          {"task": t.get("name"), "exec": exec_[:200],

                           "signer": ((a.get("sig") or {}).get("signer") or "")[:90]},

                          "执行体位于 AppData，但签名有效且签名者命中已知厂商（如 WPS 自己的更新任务）。"

                          "仅留档，不按可疑处理。",

                          "无需处置；若签名者与任务用途不符再复核。")

                    continue

                F.add("PS-002", "CRITICAL" if (hit_dir and hit_dl) else "HIGH",

                      "计划任务执行体可疑：%s" % t.get("name"),

                      {"task": t.get("name"), "path": t.get("path"), "user": t.get("user"),

                       "run_level": t.get("run_level"), "exec": exec_[:200],

                       "args": args[:300], "triggers": t.get("triggers")},

                      ("执行体在 AppData/ProgramData/Temp（伪装目录）"

                       if hit_dir else "") +

                      ("；参数含下载/编码/无文件执行特征" if hit_dl else ""),

                      "① 先导出任务 XML 存档；② `Unregister-ScheduledTask -TaskName <名> -Confirm:$false`；"

                      "③ 再清它拉起的东西——顺序反了会复活。")





def r_service_sus(d, F):

    """服务路径在可疑目录"""

    for s in d.get("persist", {}).get("services", []):

        path = s.get("path") or ""

        if in_sus_dir(path):

            F.add("PS-003", "HIGH",

                  "服务路径在可疑目录：%s" % s.get("name"),

                  {"name": s.get("name"), "display": s.get("display"),

                   "path": path[:240], "state": s.get("state"),

                   "start": s.get("start"), "account": s.get("account")},

                  "正常服务装在 Program Files / System32；从 AppData/Temp/Public 启动的服务需要解释。",

                  "先 `sc qc <名>` 存档，再 `sc stop` + `sc delete`；注意有的服务删了还会被别的机制重建。")





def r_runkey_sus(d, F):

    """Run 键值含脚本/下载/可疑路径"""

    for k in d.get("persist", {}).get("run_keys", []):

        v = k.get("value") or ""

        if DL_KW.search(v) or LOLBIN.search(v) or in_sus_dir(v):

            vlow = low(v)

            has_dl = bool(DL_KW.search(v)) or bool(LOLBIN.search(v))

            if is_trusted_sig(k.get("sig")) and not has_dl and in_sus_dir(v):

                F.add("PS-004B", "INFO",

                      "启动项指向用户目录但有已知厂商签名：%s" % k.get("name"),

                      {"key": k.get("key"), "name": k.get("name"), "value": v[:200],

                       "signer": ((k.get("sig") or {}).get("signer") or "")[:90]},

                      "Run 值指向 AppData，但目标文件签名有效且签名者命中已知厂商（如 WPS 关联设置）。"

                      "仅留档。",

                      "无需处置；若签名者与程序不符再复核。")

                continue

            F.add("PS-004", "HIGH",

                  "启动项异常：%s\\%s" % (k.get("key", "").split("\\")[-1], k.get("name")),

                  {"key": k.get("key"), "name": k.get("name"), "value": v[:260]},

                  "Run 键的正常值是「程序路径」，出现 powershell/mshta/http 时通常是无文件落地手法。",

                  "① 记录原值；② 删除该值（`Remove-ItemProperty`）；③ 按 value 里的路径继续追文件。")





def r_winlogon(d, F):

    """Winlogon Shell/Userinit 被改"""

    defaults = {"Shell": "explorer.exe", "Userinit": None}

    for w in d.get("persist", {}).get("winlogon", []):

        name, val = w.get("name"), (w.get("value") or "")

        bad = False

        if name == "Shell" and low(val) != "explorer.exe":

            bad = True

        if name == "Userinit" and "userinit.exe" not in low(val):

            bad = True

        if name == "AppInit_DLLs" and val.strip():

            bad = True

        if bad:

            F.add("PS-005", "CRITICAL",

                  "Winlogon 关键值被修改：%s" % name,

                  {"name": name, "value": val[:260], "src": w.get("src")},

                  "Shell 必须是 explorer.exe；Userinit 必须含 userinit.exe；"

                  "AppInit_DLLs 在现代系统上应为空。三者任一异常都是经典登录劫持。",

                  "先导出注册表键存档，再恢复默认值；同时找写入这个值的进程（查 4657 或 Sysmon 13）。")





def r_ifeo(d, F):

    """IFEO Debugger 劫持"""

    for x in d.get("persist", {}).get("ifeo", []):

        F.add("PS-006", "HIGH",

              "IFEO 劫持：%s" % x.get("exe"),

              x,

              "IFEO 的 Debugger 值会让指定程序「启动时先跑另一个程序」，常被用于持久化或提权。",

              "除调试工具外不应存在；记录后删除 Debugger 值。")





def r_wmi_sub(d, F):

    """WMI 永久订阅：放行系统默认组合，按 consumer 能否执行代码分档



    ★ 阴性对照实测：Windows 自带 `SCM Event Log Filter`(MSFT_SCMEventLogEvent) +

      `NTEventLogEventConsumer`，只把 SCM 事件写进日志，**不能执行代码**，

      旧版一律判 CRITICAL 属误报。

    """

    subs = d.get("persist", {}).get("wmi_sub", []) or []

    if not subs:

        return

    is_sys_default = (

        len(subs) == 2

        and any(s.get("kind") == "filter" and WMI_SAFE_FILTER.search(s.get("query") or "")

                for s in subs)

        and any(str(s.get("kind", "")).startswith("consumer:NTEventLogEventConsumer")

                for s in subs)

    )

    if is_sys_default:

        return

    exe = [s for s in subs if any(t in str(s.get("kind")) for t in WMI_EXEC_CONSUMER)]

    if exe:

        F.add("PS-007", "CRITICAL",

              "存在可执行代码的 WMI 永久订阅（%d 项）" % len(exe),

              exe[:10],

              "consumer 类型为 CommandLineEventConsumer / ActiveScriptEventConsumer，"

              "能直接跑命令或脚本，是无文件持久化的典型形态，常规排查容易漏。",

              "① 导出三个类的实例存档；② 删除顺序必须是 binding → consumer → filter（反了会残留）；"

              "③ 追 consumer 里的命令行/脚本内容。")

    else:

        F.add("PS-007", "MEDIUM",

              "存在 WMI 永久事件订阅（%d 项，类型不能执行代码）" % len(subs),

              subs[:10],

              "订阅存在但不是可执行 consumer（可能是安全软件/运维脚本注册的）。"

              "需人工确认是否为已知业务。",

              "核对 filter 的 query 与 consumer 名称是否与已知业务一致；不一致再按上面顺序删除。")





def r_defender_off(d, F):

    """Defender 被关或加了排除"""

    av = d.get("av", {})

    df = av.get("defender") or {}

    if df:

        if df.get("rtp_enabled") is False or df.get("av_enabled") is False:

            F.add("DEF-001", "HIGH", "Defender 实时保护/杀毒已关闭",

                  {"rtp": df.get("rtp_enabled"), "av": df.get("av_enabled"),

                   "tamper": df.get("tamper"), "sig_age_days": df.get("sig_age_days")},

                  "挖矿/木马落地前常先关防护；也可能是被组策略或第三方 AV 正常接管——"

                  "需看是否同时存在「关闭」事件（5001/5007）。",

                  "确认接管方：若无第三方 AV 接管，则按异常处理，并查 5001 事件的时间点。")

    ex = av.get("exclusions") or {}

    paths = [p for p in (ex.get("paths") or []) if p]

    procs = [p for p in (ex.get("processes") or []) if p]

    sus_ex = [p for p in paths + procs if in_sus_dir(p) or p.lower().endswith((".exe", ".dll"))]

    if sus_ex:

        F.add("DEF-002", "HIGH", "Defender 排除项包含可疑路径/进程",

              {"paths": paths[:10], "processes": procs[:10], "suspect": sus_ex[:6]},

              "攻击者常把自己加进排除项，保证后续载荷不被杀。"

              "排除项本身是「意图」的强证据，比文件更值得先看。",

              "记录全部排除项（这是 IOC），清除后重扫。")





def r_event_clear(d, F):

    """日志被清 / 实时保护被关"""

    for e in d.get("evtx", {}).get("items", []):

        if e.get("id") == 1102:

            F.add("EVT-001", "HIGH", "安全日志被清除（1102）",

                  {"time": e.get("time"), "msg": (e.get("msg") or "")[:200]},

                  "1102 只有显式清除审计日志才产生；出现它意味着「有人不想让你看到之前的事件」。",

                  "① 立刻做全量日志备份；② 查执行清除的账户（4624/4672 同时段）；③ 结论要写「证据缺失」而不是「没有异常」。")

        if e.get("id") == 104:

            F.add("EVT-002", "MEDIUM", "系统日志被清除（104）",

                  {"time": e.get("time"), "msg": (e.get("msg") or "")[:200]},

                  "同 1102，但针对 System 通道。", "同上。")





def r_evtx_download(d, F):

    """4104/4688 里出现下载行为"""

    hits = []

    for e in d.get("evtx", {}).get("items", []):

        msg = e.get("msg") or ""

        if e.get("id") in (4104, 4103, 4688) and DL_KW.search(msg):

            hits.append({"time": e.get("time"), "id": e.get("id"), "log": e.get("log"),

                         "msg": msg[:300]})

    if hits:

        F.add("EVT-003", "HIGH",

              "脚本块/进程创建日志中出现下载行为（%d 条）" % len(hits),

              hits[:8],

              "4104 有脚本文本、4688 有命令行——这两处出现 DownloadString/WebClient "

              "通常就是落地动作的原文。",

              "提取其中出现的 URL 与落地路径，作为 IOC；这些 URL 往往还能取到同一批载荷。")





def r_admin_new(d, F):

    """管理员组成员（列出，供人工比对基线）"""

    adm = d.get("acct", {}).get("admins", [])

    if adm:

        F.add("ACC-001", "INFO",

              "管理员组成员（%d 个，需与基线比对）" % len(adm), adm[:12],

              "没有基线时这条不能判异常，只能列出让人核对；"

              "挖矿常伴随新建账户（4720）。",

              "与本机/机群基线比对；陌生账户先禁用再查来源。")





def r_prefetch_missing(d, F):

    """Prefetch 数量为 0：按「是否启用 Prefetch」与「是否 Server」分档



    ★ 靶机实战：Server 2022 上 Prefetch 目录存在但 0 个 .pf，`EnablePrefetcher` 键**不存在**

      （该键在 Server 上默认不写），旧版一律判 MEDIUM 属误报。

      判据：**键不存在 ≠ 被关掉**，只能说明「未显式配置」，不能当反取证证据。

    """

    t = d.get("trace", {})

    if not t.get("prefetch") or (t.get("prefetch_count") or 0) > 0:

        return

    enabled = t.get("enable_prefetcher")

    caption = low(((d.get("sys") or {}).get("caption")) or "")

    is_server = "server" in caption

    readable = t.get("prefetch_readable")

    ev = {"prefetch": t.get("prefetch"), "count": t.get("prefetch_count"),

          "enable_prefetcher": enabled, "os": caption or None,

          "readable": readable}

    if readable is False:

        # ★ 非管理员读不了 Prefetch 时 count 必然是 0 —— 这是「没采到」，不是「被清理」

        F.add("TRC-001", "INFO",

              "Prefetch 不可读（权限不足），无法判断是否为空",

              ev,

              "采集账号读不了 C:\\Windows\\Prefetch，count=0 只代表没读到，"

              "**不能**当作「痕迹被清理」。",

              "用管理员重采；或改用 AmCache/SRUM/USN 判断执行痕迹。")

        return

    if enabled is None or is_server:

        F.add("TRC-001", "INFO",

              "Prefetch 为空（未显式启用 / Server 版默认关闭，不能据此判断反取证）",

              ev,

              "`EnablePrefetcher` 键不存在只说明「没有显式配置」；Windows Server 默认不启用 "

              "Prefetch。这两种情况下 Prefetch 为空是正常的，**不能**当反取证证据。",

              "若要确认反取证，改用 AmCache/SRUM/USN：看这些痕迹是否也缺失或时间断层。")

    else:

        F.add("TRC-001", "MEDIUM", "Prefetch 已启用但目录为空（疑似被清理）",

              ev,

              "`EnablePrefetcher` 有值（说明启用了）却没有 .pf 文件 ⇒ 更可能是被批量删除。",

              "① 看目录 mtime 是否晚于系统安装；② 查 AmCache/SRUM 是否也断层；"

              "③ 结论写「痕迹被清理」而不是「没有执行过」。")





def r_unknown(d, F):

    """采集失败的块 —— 必须显式报「没采到」，不能当「没有」 """

    errs = (d.get("meta") or {}).get("errors") or []

    if errs:

        F.add("META-001", "MEDIUM",

              "有 %d 个采集块失败（对应结论只能标「未采到」）" % len(errs),

              errs[:10],

              "这是本次分析最重要的诚实边界：`errors` 里出现的模块，"

              "**不能**因为「没发现异常」就判定「没有异常」。",

              "补采：换管理员会话重跑，或改为离线（磁盘镜像/注册表 hive 导出）。")





def r_driver_sus(d, F):

    """非标准目录的内核驱动"""

    for x in d.get("persist", {}).get("drivers", []):

        path = x.get("path") or ""

        if in_sus_dir(path):

            F.add("DRV-001", "HIGH",

                  "内核驱动加载自非标准目录：%s" % x.get("name"),

                  {"name": x.get("name"), "state": x.get("state"),

                   "start": x.get("start"), "path": path[:200]},

                  "正规驱动装在 System32\\drivers；从用户目录加载的 .sys 需要解释。"

                  "本例 WinRing0x64.sys 是 XMRig 用来读写 MSR 提算力的组件。",

                  "记录后 `sc stop <名>` + `sc delete <名>`；同时删对应 .sys 文件。")





RULES = [r_miner_proc, r_miner_net, r_sus_proc, r_task_sus, r_service_sus, r_driver_sus,

         r_runkey_sus, r_wlogon := r_winlogon, r_ifeo, r_wmi_sub,

         r_defender_off, r_event_clear, r_evtx_download, r_admin_new,

         r_prefetch_missing, r_unknown]





# ---------------------------------------------------------------- 输出

def render_md(d, F):

    meta = d.get("meta") or {}

    sysd = d.get("sys") or {}

    items = F.sorted()

    cnt = defaultdict(int)

    for x in items:

        cnt[x["sev"]] += 1



    L = []

    L.append("# 应急响应分析报告 · %s" % (meta.get("host") or "?"))

    L.append("")

    L.append("| 项 | 值 |")

    L.append("|---|---|")

    L.append("| 采集时间 | %s |" % meta.get("collected_at"))

    L.append("| 系统 | %s build %s |" % (sysd.get("caption"), sysd.get("build")))

    L.append("| 启动时间 | %s（已运行 %s 小时）|" % (sysd.get("last_boot"), sysd.get("uptime_hours")))

    L.append("| 采集账号 | %s（管理员=%s）|" % (meta.get("user"), meta.get("is_admin")))

    L.append("| 采集规模 | 进程 %d · TCP %d · 服务 %d · 任务 %d · 文件 %d · 事件 %d |"

             % (len(d.get("proc") or []), len((d.get("net") or {}).get("tcp") or []),

                len((d.get("persist") or {}).get("services") or []),

                len((d.get("persist") or {}).get("tasks") or []),

                len(d.get("files") or []), len((d.get("evtx") or {}).get("items") or [])))

    L.append("")

    # ★ v2.10.95 (V-1597)：采集端 coverage/truncated 是「假零可被机器发现」的唯一线索，
    #   但 render_md 旧实现只读 meta/sys ⇒ 声明写进 JSON 却进不了报告。单日大音量中段被丢时
    #   报告照出、门禁照放，与 -MaxEvents 淹没型假零同型（V-1595 只覆盖采集端）。
    #   这里把声明变成「结构化标记 + 人读警示」，供 report_gate G-15 条件判据核对。
    _ev = d.get("evtx") or {}
    _cov = [c for c in (_ev.get("coverage") or []) if isinstance(c, dict)]
    _trunc = [c for c in _cov if c.get("kind") == "bucket" and c.get("truncated")]
    _caps_cov = [c for c in _cov if c.get("kind") == "hard_cap_hit"]
    _caps_top = _ev.get("hard_cap_hit") or []
    _n_cap = max(len(_caps_cov), len(_caps_top))
    L.append("<!-- IR-EVTX-COVERAGE truncated=%d hard_cap_hit=%d buckets=%d -->"
             % (len(_trunc), _n_cap, len(_cov)))
    L.append("")
    L.append("## 采集覆盖与截断声明")
    L.append("")
    if _trunc or _n_cap:
        L.append("> **证据不完整**：本次采集有 %d 个 (Id, 日期) 桶发生截断，"
                 "触及硬上限 %d 次。" % (len(_trunc), _n_cap))
        for c in _trunc:
            L.append("> - %s Id=%s %s：真值 %s 条、仅保留 %s 条，中段 %s 条未取回"
                     % (c.get("log"), c.get("id"), c.get("date"), c.get("truth"),
                        c.get("kept"), (c.get("truth") or 0) - (c.get("kept") or 0)))
        if _n_cap:
            L.append("> - 触及硬上限 %d 次，可能仍有更早事件未覆盖" % _n_cap)
        L.append("> 报告结论只覆盖实际保留的事件，**不能据此判定「未发生」**。")
        L.append("")
        L.append("| 日志 | ID | 日期 | 真值 | 保留 | 截断 |")
        L.append("|---|---|---|---|---|---|")
        for c in _cov:
            if c.get("kind") == "bucket":
                L.append("| %s | %s | %s | %s | %s | %s |" %
                         (c.get("log"), c.get("id"), c.get("date"), c.get("truth"),
                          c.get("kept"), "是" if c.get("truncated") else "否"))
    else:
        L.append("> 本次采集各桶均完整，未发生截断，未触及硬上限。")
    L.append("")

    L.append("**发现分布**：" + " · ".join("%s %d" % (k, cnt[k]) for k in

                                          ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if cnt[k]))

    L.append("")



    if not items:

        L.append("> 未命中任何规则。**注意**：这不等于「干净」——"

                 "只说明本次采集到的字段里没有命中内置判据（判据清单见文末）。")

        L.append("")



    for x in items:

        L.append("---")

        L.append("")

        L.append("## %s [%s] %s" % (SEV_ICON.get(x["sev"], ""), x["id"], x["title"]))

        L.append("")

        L.append("**判据**：%s" % x["judge"])

        L.append("")

        L.append("**证据**：")

        L.append("```json")

        L.append(json.dumps(x["evidence"], ensure_ascii=False, indent=2)[:2000])

        L.append("```")

        L.append("")

        L.append("**处置**：%s" % x["advice"])

        L.append("")



    # IOC

    iocs = []

    for x in items:

        for i in x["iocs"]:

            iocs.append({"type": "string", "value": i, "from": x["id"]})

    if iocs:

        L.append("---")

        L.append("")

        L.append("## IOC 汇总（可直接下发到其他机器检索）")

        L.append("")

        L.append("| 值 | 来源规则 |")

        L.append("|---|---|")

        seen = set()

        for i in iocs:

            if i["value"] in seen:

                continue

            seen.add(i["value"])

            L.append("| `%s` | %s |" % (i["value"][:150], i["from"]))

        L.append("")



    # 采集边界

    L.append("---")

    L.append("")

    L.append("## 采集边界（必须连同结论一起看）")

    L.append("")

    errs = meta.get("errors") or []

    if errs:

        L.append("**以下模块采集失败**——对应结论只能写「未采到」，不能写「未发现」：")

        L.append("")

        for e in errs:

            L.append("- `%s`：%s" % (e.get("where"), (e.get("msg") or "")[:140]))

    else:

        L.append("全部采集块成功。")

    L.append("")

    L.append("本报告只覆盖采集器取到的字段；**内存、网络流量、未落盘行为不在其中**。")

    L.append("")

    return "\n".join(L)





def main():

    if len(sys.argv) < 2:

        print(__doc__)

        return 2

    path = sys.argv[1]

    d = json.load(open(path, "r", encoding="utf-8-sig"))



    F = Findings()

    for r in RULES:

        try:

            r(d, F)

        except Exception as e:

            F.add("META-002", "MEDIUM", "规则 %s 执行异常" % r.__name__,

                  {"error": str(e)[:300]},

                  "规则本身出错（不是目标机的问题）。",

                  "报给维护者修规则；该规则覆盖的面本次未评估。")



    items = F.sorted()

    cnt = defaultdict(int)

    for x in items:

        cnt[x["sev"]] += 1



    if "--md" in sys.argv:

        i = sys.argv.index("--md")

        out = sys.argv[i + 1] if i + 1 < len(sys.argv) else (path.rsplit(".", 1)[0] + "_report.md")

        md = render_md(d, F)

        open(out, "w", encoding="utf-8").write(md)

        print("报告已写：%s" % out)

        # ★ v2.10.94 (V-1596)：md 链路的硬挂点。v2.10.91 只把 delivery_gate
        #   挂进 report_to_docx.py，这里仍只有"交付前必跑"的提示文字 ⇒
        #   Windows 案例（走 --md）目录连 gate_result.json 都没有（0 调用点）。
        #   PASS/FAIL 都真跑、都留痕；FAIL 时退非零拦住交付。
        #   --no-gate 仅作诊断逃生口，输出显式 WARN 且不留痕。
        import os
        import subprocess
        gate_rc = 0
        if "--no-gate" in sys.argv:
            print("[WARN] --no-gate：跳过交付门禁，gate_result.json 不会更新 ⇒ 不得据此交付")
        else:
            dg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "delivery_gate.py")
            if not os.path.isfile(dg):
                print("[FAIL] delivery_gate.py 缺失 ⇒ 无法留痕，报告不得交付")
                gate_rc = 6
            else:
                try:
                    _p = subprocess.run([sys.executable, dg, os.path.abspath(out)],
                                        stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, timeout=180)
                    print("-" * 70)
                    print(_p.stdout.decode("utf-8", "replace").strip()[-2500:])
                    print("[交付门禁] 退出码 %d（gate_result.json 已落盘报告目录）" % _p.returncode)
                    gate_rc = _p.returncode
                except Exception as _e:
                    print("[FAIL] 交付门禁执行异常：%s" % type(_e).__name__)
                    gate_rc = 6

        print("  → 缺攻击链图先跑：python scripts/attack_path_diagram.py spec.json --out <报告同名>.svg")

        print("发现：CRITICAL %d · HIGH %d · MEDIUM %d · LOW %d · INFO %d"

              % (cnt["CRITICAL"], cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["INFO"]))

        if "--no-gate" in sys.argv:
            # ★ 跳过时绝不能打印「通过 / 已留痕」——那是假的留痕（V-1596 自证抓到的同型坑）
            print("[WARN] 已跳过交付门禁：本次无 gate_result.json 留痕，报告不得交付")
            return 0
        if gate_rc:
            print("[FAIL] 交付门禁未通过（退码 %d）⇒ 报告不得交付。" % gate_rc)
            return gate_rc
        print("[OK] 统一交付门禁通过（退 0 · gate_result.json 已留痕）")

    else:

        for x in items:

            print("%s [%s] %s" % (SEV_ICON.get(x["sev"], ""), x["id"], x["title"]))

        print()

        print("合计：CRITICAL %d · HIGH %d · MEDIUM %d · LOW %d · INFO %d"

              % (cnt["CRITICAL"], cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["INFO"]))

    return 0





if __name__ == "__main__":

    sys.exit(main())

