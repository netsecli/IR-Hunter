#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
evtx_query.py  v2  (2026-09-24)
随「网络安全应急响应专家-进阶版 · 猎影」专家包 v2.10.130 分发 / 同时随 ir-kit 分发

离线解析 wevtutil 导出的 .evtx，按 EventID / 时间窗 / 关键字筛选并输出。
跨平台：Windows / Linux / macOS 均可（需要 Evtx 包，见下）。

---------------------------------------------------------------------
★ v2 修了什么（2026-09-24，实跑验收时发现）
---------------------------------------------------------------------
v1 的 `--since 2026-09-24`（**只给日期**）会被**静默忽略**：
  正则要求必须带时分秒 ⇒ 解析返回 None ⇒ 过滤分支整体不执行，
  而且头部连 `filter time` 那一行都不打印 ⇒ 分析师看不到任何异常，
  以为在看「当天」，实际在看**全历史**。
  ⇒ 这是「失败被伪装成成功」，取证场景下会让时间线结论整体失真。
另有：**不再硬编码事件 XML 的命名空间 URI**（改用 ElementTree 通配 `{*}tag`）——
  原字面量属命名空间标识符、不是链接，但会被「发布包零外链」扫描判为外链；
  改用通配后源码不依赖该 URI，且对命名空间改写更健壮（详见常量处的注释）。
v2 起：① 只给日期 = 该日 00:00:00（--until 为 23:59:59）；
        ② 给的字符串**解析不了就硬失败（exit 2）**，绝不静默降级；
        ③ 头部逐项回显哪几个过滤条件生效、哪几个未设置。

---------------------------------------------------------------------
★★ 必读：python-evtx 的解析局限（真机实测，2026-09-24）
---------------------------------------------------------------------
本解析器基于 python-evtx 0.8.1（Apache-2.0）。实测它【不是】100% 健壮：

  实测对象：wevtutil epl 从运行中的 Windows 10 导出的 System.evtx
    - Windows 原生 Get-WinEvent 读出           : 439 条
    - python-evtx 迭代出的 Record 对象         : 439 个（一致 ⇒ 导出文件完好）
    - 其中 .xml() 能成功渲染的                 : 408 条
    - 抛 UnicodeDecodeError / XML 解析失败的   :  31 条（约 7%）

  ⇒ 失败发生在【解析器内部解码】，不是采集或导出损坏 —— 已用原生工具交叉验证。
  ⇒ 但如果有任何一条记录抛异常而不捕获，**整个通道的解析会当场中断**，
     该通道将产出 0 条证据（这是最危险的失败形态：看起来"没日志"，实际是解析器崩了）。

  ★ 因此本脚本**逐条 try/except**，跳过坏记录并**如实上报失败数**。
    取证结论引用前，务必看输出的 "parse coverage" —— 覆盖率不足时，
    改用 Windows 原生 Get-WinEvent 在小机上交叉复核：
        Get-WinEvent -Path <file>.evtx | Measure-Object
        Get-WinEvent -FilterHashtable @{Path='<file>.evtx'; Id=4768,4769,4624}

---------------------------------------------------------------------
★ 另一条实测结论：不要用文件大小判断"有没有事件"
---------------------------------------------------------------------
evtx 按 64 KiB chunk 分配。实测同一批次导出的多个通道，文件大小都是
69,632 B（=4096 文件头 + 1 个 chunk），但解析出来从 0 条到 61 条都有。
⇒ **文件大小与事件数无关**。判断有无事件只有一条路：解析计数（本脚本做的事）。

---------------------------------------------------------------------
用法
---------------------------------------------------------------------
  python evtx_query.py <path...> [选项]

  path             .evtx 文件或目录（目录则递归收集 *.evtx）

选项
  --eids 4768,4769,4624    只看这些 EventID（逗号分隔；必须为数字）
  --since <时间>           只保留 TimeCreated >= 该时间（UTC）
  --until <时间>           只保留 TimeCreated <= 该时间（UTC）
                           时间格式：`YYYY-MM-DD` 或 `YYYY-MM-DD HH:MM[:SS]`
                           · 只给日期时，--since = 该日 00:00:00，
                             --until = 该日 23:59:59（含当天全天）
                           · ★ 解析不了即 exit 2 硬失败（v1 会静默忽略！）
  --grep <文本>            在 EventData / Provider 中不区分大小写搜索
  --limit N                明细最多打印 N 条（默认 40，0=不限）
  --json OUT.json          把匹配到的记录写成 JSON
  --csv  OUT.csv           把匹配到的记录写成 CSV
  --quiet                  只输出统计与覆盖率，不打印明细

退出码
  0 正常；2 --since/--until/--eids 参数非法；3 找不到 Evtx 包；4 找不到 .evtx 文件
---------------------------------------------------------------------
"""

# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import os
import re
import sys
import csv
import json
import glob
import time
import argparse
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))


def _load_evtx():
    """优先直接 import；失败则尝试 ir-kit 内的布局（<kit>/py/Evtx）。"""
    try:
        from Evtx.Evtx import Evtx
        return Evtx, "env"
    except ImportError:
        pass
    cands = [
        os.path.join(HERE, "..", "py"),
        os.path.join(HERE, "..", "..", "py"),
        os.path.join(HERE, "..", "..", "..", "py"),
        "/opt/ir-kit/py",
    ]
    for p in cands:
        if os.path.isdir(os.path.join(p, "Evtx")):
            sys.path.insert(0, p)
            from Evtx.Evtx import Evtx
            return Evtx, p
    sys.stderr.write(
        "[!] 找不到 Evtx 包。\n"
        "    本机安装：pip install python-evtx\n"
        "    ir-kit 内：把本脚本放在 <kit>/scripts/ 下，让 <kit>/py 可达\n")
    raise SystemExit(3)


Evtx, EVTX_SRC = _load_evtx()
# ★ 不硬编码事件 XML 的命名空间 URI。
#   理由（两条，都不是"为了好看"）：
#     ① 事件提供程序理论上可写入不同的命名空间前缀/URI，写死 URI 会直接解析失败；
#        用 ElementTree 的命名空间通配 `{*}tag` 只按【标签本地名】匹配，更健壮。
#     ② 该 URI 的字面量带有「网页链接前缀」的形态，会被「发布包零外链」扫描判为外链
#        （它其实是命名空间标识符、不是链接）—— 与其争辩，不如让源码不依赖它。
#   要求 Python >= 3.8（`{*}` 通配自 3.8 起支持；本包解析链路要求 >= 3.9）。
NS = "{*}"      # 用法：root.find(NS + "System")
# 用于从事件记录里提取 TimeCreated（容忍 T 或空格分隔；秒可缺失）
# ★ 注意：这里只 match 前缀，允许后面跟 ".微秒+00:00" 之类的尾巴
TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})")


DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
FULL_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?$")


def parse_ts_exact(s, end_of_day=False, opt=""):
    """把命令行给的时间串解析成 naive datetime。

    ★ v2 起：解析失败 **抛 ValueError**，由调用方转成 exit 2 —— 绝不返回 None
      静默吞掉过滤条件（v1 正是这样把 `--since 2026-09-24` 变成空操作的）。

    接受：
        YYYY-MM-DD                 只给日期；end_of_day=False -> 00:00:00
                                                  True  -> 23:59:59
        YYYY-MM-DD HH:MM[:SS]      精确到分或秒（'T' 分隔也接受）
    """
    t = (s or "").strip()
    if not t:
        raise ValueError("%s 为空" % (opt or "时间"))
    m = DATE_RE.match(t)
    if m:
        y, mo, d = (int(x) for x in m.groups())
        hh, mm, ss = (23, 59, 59) if end_of_day else (0, 0, 0)
        try:
            return datetime(y, mo, d, hh, mm, ss)
        except ValueError:
            raise ValueError("%s 不是合法日期: %r" % (opt or "时间", s))
    m = FULL_RE.match(t)
    if m:
        y, mo, d, hh, mm = (int(x) for x in m.groups()[:5])
        ss = int(m.group(6)) if m.group(6) else 0
        try:
            return datetime(y, mo, d, hh, mm, ss)
        except ValueError:
            raise ValueError("%s 不是合法时间: %r" % (opt or "时间", s))
    raise ValueError(
        "%s 格式无法识别: %r\n"
        "    接受：`YYYY-MM-DD` 或 `YYYY-MM-DD HH:MM[:SS]`（例：--since 2026-09-24）" % (opt or "时间", s))


def parse_rec_ts(s):
    """从事件记录的 TimeCreated 取 naive UTC datetime；取不到返回 None。

    ★ 与命令行参数解析器 parse_ts_exact **刻意分开**，因为失败语义不同：
        · 参数写错      -> 分析师的手误，必须硬失败（exit 2），否则静默失真；
        · 记录时间戳缺失 -> 数据本身的客观状态，应【计数 + 告警】后跳过，
                            绝不硬失败，也绝不无声丢弃。
    """
    if not s:
        return None
    m = TS_RE.match(s)
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def record_to_dict(xml_text):
    """渲染后的 XML -> 扁平 dict。失败抛异常，由调用方捕获。"""
    root = ET.fromstring(xml_text)
    d = {"Provider": None, "EventID": None, "Level": None, "Channel": None,
         "Computer": None, "EventRecordID": None, "TimeCreated": None,
         "EventData": {}}
    sysel = root.find(NS + "System")
    if sysel is not None:
        pr = sysel.find(NS + "Provider")
        if pr is not None:
            d["Provider"] = pr.get("Name")
        for tag in ("EventID", "Level", "Channel", "Computer", "EventRecordID"):
            el = sysel.find(NS + tag)
            if el is not None:
                d[tag] = (el.text or "").strip()
        tc = sysel.find(NS + "TimeCreated")
        if tc is not None:
            d["TimeCreated"] = tc.get("SystemTime")
    ed = root.find(NS + "EventData")
    if ed is not None:
        for i, x in enumerate(ed.findall(NS + "Data")):
            k = x.get("Name") or ("_unnamed_%d" % i)
            d["EventData"][k] = (x.text or "").strip()
    ud = root.find(NS + "UserData")
    if ud is not None:
        # UserData 结构随事件而异，退化为「叶子标签名=值」的扁平收集
        for leaf in ud.iter():
            if len(list(leaf)) == 0 and leaf.text and leaf.text.strip():
                tag = leaf.tag.split("}")[-1]
                d["EventData"].setdefault(tag, leaf.text.strip())
    return d


def collect_files(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            out.extend(sorted(glob.glob(os.path.join(p, "**", "*.evtx"), recursive=True)))
        elif os.path.isfile(p):
            out.append(p)
        else:
            sys.stderr.write("[!] 路径不存在，跳过: %s\n" % p)
    return out


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--eids", default="")
    ap.add_argument("--since", default="")
    ap.add_argument("--until", default="")
    ap.add_argument("--grep", default="")
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--json", dest="json_out", default="")
    ap.add_argument("--csv", dest="csv_out", default="")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    # ★ v2：参数解析失败一律 exit 2，绝不静默丢掉过滤条件（v1 的 P1 缺陷）
    want_eids = set(x.strip() for x in a.eids.split(",") if x.strip())
    bad_eids = sorted(e for e in want_eids if not e.isdigit())
    if bad_eids:
        sys.stderr.write("[!] --eids 含非数字项: %s\n    必须是逗号分隔的整型 EventID（例：--eids 4768,4769,4624）\n"
                         % ",".join(bad_eids))
        return 2
    try:
        since = parse_ts_exact(a.since, end_of_day=False, opt="--since") if a.since else None
        until = parse_ts_exact(a.until, end_of_day=True,  opt="--until") if a.until else None
    except ValueError as e:
        sys.stderr.write("[!] 时间参数无法解析：%s\n" % e)
        return 2
    if since and until and since > until:
        sys.stderr.write("[!] --since(%s) 晚于 --until(%s)，结果必然为空 —— 请检查参数\n" % (since, until))
        return 2
    grep = a.grep.lower() if a.grep else ""

    files = collect_files(a.paths)
    if not files:
        sys.stderr.write("[!] 没有找到 .evtx 文件\n")
        return 4

    print("=" * 78)
    print(" evtx_query.py v2  |  evtx 包来源: %s" % EVTX_SRC)
    print("=" * 78)
    print("files            : %d" % len(files))
    # ★ v2：逐项回显「生效 / 未设置」，杜绝 v1 那种"过滤没生效却看不出来"
    print("filter eids      : %s" % (",".join(sorted(want_eids)) if want_eids else "(未设置，不过滤 EventID)"))
    if since or until:
        _s = since.strftime("%Y-%m-%d %H:%M:%S") if since else "(不设下界)"
        _u = until.strftime("%Y-%m-%d %H:%M:%S") if until else "(不设上界)"
        print("filter time(UTC) : %s .. %s" % (_s, _u))
        if a.since and len(a.since.strip()) == 10:
            print("                   (--since 只给日期 -> 按 %s 00:00:00 处理)" % a.since.strip())
        if a.until and len(a.until.strip()) == 10:
            print("                   (--until 只给日期 -> 按 %s 23:59:59 处理，含当天全天)" % a.until.strip())
    else:
        print("filter time(UTC) : (未设置 --since/--until，**不按时间过滤** —— 覆盖全历史)")
    print("filter grep      : %s" % (a.grep if grep else "(未设置，不过滤关键字)"))
    print()

    grand_total = 0
    grand_ok = 0
    grand_fail = 0
    grand_matched = 0
    grand_ts_unknown = 0
    matched = []
    per_file = []

    for f in files:
        t0 = time.time()
        total = ok = fail = match = ts_unknown = 0
        modes = Counter()
        ch_counter = Counter()
        try:
            with Evtx(f) as log:
                for rec in log.records():
                    total += 1
                    try:
                        xml_text = rec.xml()
                    except Exception as e:
                        fail += 1
                        modes[type(e).__name__] += 1
                        continue
                    try:
                        d = record_to_dict(xml_text)
                    except Exception:
                        fail += 1
                        modes["XMLError"] += 1
                        continue
                    ok += 1
                    if d.get("Channel"):
                        ch_counter[d["Channel"]] += 1
                    if want_eids and (d.get("EventID") or "") not in want_eids:
                        continue
                    ts = parse_rec_ts(d.get("TimeCreated"))
                    if (since or until) and ts is None:
                        # ★ 时间戳取不到 ⇒ 无法归入时间窗。必须计数上报，
                        #   否则它就是"被时间窗吃掉、却不在任何计数里"的幽灵记录。
                        ts_unknown += 1
                        continue
                    if since and ts < since:
                        continue
                    if until and ts > until:
                        continue
                    if grep:
                        blob = (json.dumps(d["EventData"], ensure_ascii=False) + " " +
                                str(d.get("Provider") or "")).lower()
                        if grep not in blob:
                            continue
                    match += 1
                    d["_file"] = os.path.basename(f)
                    matched.append(d)
        except Exception as e:
            print("  !! %-56s OPEN-FAIL %s" % (os.path.basename(f)[:56], e))
            per_file.append((os.path.basename(f), total, ok, fail, match, modes))
            continue

        cov = (100.0 * ok / total) if total else 0.0
        print("  %-58s rec=%-6d ok=%-6d fail=%-4d cov=%5.1f%%  match=%-5d %.2fs"
              % (os.path.basename(f)[:58], total, ok, fail, cov, match, time.time() - t0))
        if fail:
            print("      parse failures: %s" % ", ".join("%s:%d" % kv for kv in modes.most_common()))
        if ts_unknown:
            print("      \u26a0 时间窗过滤丢弃 %d 条【时间戳缺失/畸形】的记录 —— "
                  "它们归不进时间窗，但**不属于**「不匹配」；引用匹配计数前须知" % ts_unknown)
        per_file.append((os.path.basename(f), total, ok, fail, match, modes))
        grand_total += total
        grand_ts_unknown += ts_unknown
        grand_ok += ok
        grand_fail += fail
        grand_matched += match

    print()
    print("=" * 78)
    print(" parse coverage : %d/%d = %.1f%%   (失败 %d 条 -- 见脚本头部说明)"
          % (grand_ok, grand_total, (100.0 * grand_ok / grand_total) if grand_total else 0.0, grand_fail))
    print(" matched        : %d" % grand_matched)
    if grand_ts_unknown:
        print(" [i] 另有 %d 条记录因【时间戳取不到】被时间窗过滤丢弃（已计入上面的 rec/ok，未计入 matched）"
              % grand_ts_unknown)
    if grand_fail:
        print(" [!] 解析覆盖率 < 100%：引用结论前请用原生 Get-WinEvent 交叉复核")
    print("=" * 78)

    if not a.quiet and matched:
        print()
        eid_cnt = Counter(d.get("EventID") for d in matched)
        print("matched EventID distribution:")
        for k, v in eid_cnt.most_common(15):
            print("   eid=%-8s %d" % (k, v))
        print()
        lim = len(matched) if a.limit == 0 else min(a.limit, len(matched))
        print("first %d matched record(s):" % lim)
        for d in matched[:lim]:
            keys = list(d["EventData"].keys())[:4]
            kv = "; ".join("%s=%s" % (k, str(d["EventData"][k])[:60]) for k in keys)
            print("   [%s] eid=%-6s %s | %s | %s" % (
                d["_file"][:26], d.get("EventID"), d.get("TimeCreated"),
                (d.get("Provider") or "")[:34], kv))

    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump(matched, fh, ensure_ascii=False, indent=1)
        print("\n[wrote] %s (%d records)" % (a.json_out, len(matched)))

    if a.csv_out:
        cols = ["_file", "TimeCreated", "EventID", "Channel", "Provider", "Computer",
                "EventRecordID", "EventData"]
        with open(a.csv_out, "w", encoding="utf-8-sig", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for d in matched:
                row = {k: d.get(k) for k in cols if k != "EventData"}
                row["EventData"] = json.dumps(d["EventData"], ensure_ascii=False)
                w.writerow(row)
        print("[wrote] %s (%d records)" % (a.csv_out, len(matched)))

    return 0


if __name__ == "__main__":
    sys.exit(main())
