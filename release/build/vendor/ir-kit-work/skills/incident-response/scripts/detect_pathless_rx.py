#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
detect_pathless_rx.py — 「路径丢失可执行映射组」检测器（v3.2，ir-kit 内嵌版）

======================================================================
v3.2 变更（2026-09-14，139 kernel 7.0.0-31 只读验证发现）
======================================================================
【缺陷】v3.1 的门禁分母 = pslist 去重 PID 全集。该口径在「内核线程少的机器」
  （如 CentOS 7 / kernel 3.10，pslist 137、内核线程约 90）尚可，但在内核线程
  占比高的机器上会「分母虚高 → 覆盖度虚低 → 假 FAIL」：

    139 (kernel 7.0.0-31) 实测：
      pslist 去重 PID          254
      ├─ 其中内核线程（无 mm） 218   ← 永远不可能出现在 proc.Maps 输出里
      └─ 其中用户态进程        36    ← ★ 正确分母
      proc.Maps 覆盖 PID        35
      v3.1 覆盖率 = 35/254 = 13.8%  < 15% 阈值  → 假 FAIL (rc=3)
      v3.2 覆盖率 = 35/36  = 97.2%            → PASS ✓

  根因与 Task #76「proc.Maps 覆盖 35/254 疑似缺陷」是同一个：内核线程
  task_struct.mm == NULL，本就没有内存映射，不是分析器漏采。

【修复】
  1. 新增 --kthreads <file>：喂入 linux.kthreads 输出，用其 TID 集合从 pslist
     分母里扣除内核线程（实测 kthreads TID ⊆ pslist PID，扣除安全）。
     有了它，覆盖度即转为「用户态口径」，7.0 上 35/36 = 97.2% → PASS。
  2. 无 --kthreads 时，低覆盖度默认仍判 FAIL（rc=3）—— 保持 v3.1 的安全语义
     （绝不静默放行真截断：实测 3.10 未打补丁 maps.txt 10/137=7.3% 必须 FAIL）。
     若操作者确知本机内核线程占比高、且不便生成 kthreads，可显式加
     --assume-kthread-heavy 降级为 ADVISORY（rc=4）。★ 该分支必须先经
     人工确认「parsed 数量与真实用户态进程规模相符」，不得默认启用。
  3. 门禁消息明确区分三态：PASS / ADVISORY / FAIL，并说明判据。

  退出码：0=PASS  3=FAIL(结果不可采信)  4=ADVISORY(需复核分母)

======================================================================
一、要解决的问题（不变）
======================================================================
Volatility 3 解析部分镜像的 vm_file/dentry 链时会丢失文件路径，使「有文件背书」
的映射退化成 inode=0 / path='-' 的样子。后果分两层：
  ① is_valid() 取到 None → linux.malfind 崩溃（第一层缺陷，需打补丁修复）
  ② 补丁后 malfind 仍 0 命中（第二层缺陷）→ 必须自建规则替代
本检测器对「路径丢失」现象做后处理，从 linux.proc.Maps 输出中挑出可疑的
「运行期加载的客体」（dlopen / LD_PRELOAD / memfd 无文件执行）。

⚠️ 前提：必须先打 is_valid() 补丁。未打补丁时 proc.Maps 输出本身被截断到个位数
   进程（实测 10/137），输出里根本看不到载荷进程 —— 本脚本会因此「零命中」，
   这是假阴性而非「系统干净」。故 03-analyze-mem.sh 调用本脚本前会先做
   完整性门禁（见 --pslist / --kthreads 参数）。

======================================================================
二、实测标定集
======================================================================
2.1 L4 镜像 maps_fixed.txt（kali 3.10，28 进程 / 1277 段）
  PID    进程            类型        期望
  25004  python          L4-A 载荷   检出（dlopen 的恶意对象）
  25008  l4_memfd.bin   L4-B 载荷   检出（memfd 无文件执行）
  25170  sleep           L4-C 载荷   检出（LD_PRELOAD 注入）
  876    dhclient        良性        不报（自身主程序）
  1327   qmgr            良性        不报
  22233  pickup          良性        不报
  1891   containerd      良性        不报（静态链接，0 依赖库）
  ⇒ 载荷检出 3/3；良性进程 4/4 正确降级。S1 零误报。

2.2 139 干净基线（Ubuntu 26.04 / kernel 7.0.0-31，35 进程 / 4986 段）
  139 未落任何载荷（只读验证）⇒ 任何命中都是误报。
  实测命中 0（HIGH=0 MEDIUM=0 LOW=0）⇒ ★ 跨内核零误报基线成立。
  覆盖率 35/36 = 97.2%（用户态口径）。

======================================================================
三、规则（三信号，不变）
======================================================================
【通用前提】候选段 = Protection 含 'x' 且 Inode==0 且 Path=='-'
  （Vol 对本就无路径的段会显式标 'Anonymous Mapping'/'[heap]'/'[stack]'/'[vdso]'，
    故 Path=='-' 本身就意味着「Vol 认定它是文件映射却拿不到路径」）

S1 —— mmap 区注入对象（最强信号，零误报）
    路径丢失的「完整映像组」（组内含 r-x 与 rw-）中，基址 != 本进程最低段地址。
    含义：进程自身主程序在最低地址；出现第二个映像组 = 运行期被加载的客体。
    实测：25170 ✅  25004 ✅ ；4 个良性进程全部只有 1 组且为最低地址 → 零误报

S2 —— 组数 ≥ 2（S1 的等价冗余校验）

S3 —— 无盘落地进程（memfd 专用，需人工复核）
    进程仅有 1 组且位于最低地址，但 resolved_lib_count <= 3。
    ⚠️ 局限：静态链接的良性二进制（containerd resolved_lib=0）也满足。
      故 S3 降级为 MEDIUM，必须叠加 comm / uid 人工复核
      （实测 25008 的 uid 显示 '-'，可秒判）。
    实测：25008 ✅（resolved_lib=2）

======================================================================
四、已知边界
======================================================================
  1. 依赖已打过 is_valid() 补丁的 proc.Maps 输出（未打补丁 = 必然假阴性）。
  2. S3 无法单独区分「memfd 载荷」与「静态链接良性二进制」。
  3. 无 inode 的文件映射在许多内核实为普遍现象（自身主程序一律如此），
     故本规则只对「额外映像组」有效，不能对「路径丢失本身」报警。
  4. （v3.2）无 --kthreads 时，低覆盖度只能判 ADVISORY，无法区分
     「崩溃截断」与「内核线程占比高」。

用法
----
    python detect_pathless_rx.py maps.txt
    python detect_pathless_rx.py maps.txt --json
    python detect_pathless_rx.py maps.txt --min-level HIGH
    python detect_pathless_rx.py maps.txt --pslist pslist.txt                 # 门禁分母
    python detect_pathless_rx.py maps.txt --pslist pslist.txt \\
        --kthreads kthreads.txt                                               # ★ v3.2 推荐
    python detect_pathless_rx.py maps.txt --psscan psscan.txt                 # 退化（含堆积）
"""

import sys
import json
import argparse
from collections import OrderedDict

SEP = "\t"
ANON_LABELS = {"Anonymous Mapping", "[heap]", "[stack]", "[vdso]", "[vvar]", "[vsyscall]"}
S3_LIB_THRESHOLD = 3      # 解析库数量 <= 此值 视为「无盘落地」候选
DEFAULT_MIN_RATIO = 15    # maps 覆盖度(% of 有效分母) 低于此值 → 疑似崩溃截断
MIN_ABS_PARSED = 10       # 绝对下界：解析进程数少于此值 必为截断


def _gi(h):
    try:
        return int(h, 16)
    except Exception:
        return 1 << 62


def parse_maps(path):
    procs = OrderedDict()
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip() or line.startswith("Progress:"):
                continue
            if line.startswith("Volatility "):
                continue
            if "Process" in line and "Start" in line:
                continue
            if "will be removed in the first release" in line or line.strip().startswith("warnings.warn"):
                continue
            if line.count(SEP) < 9:
                continue
            f = line.split(SEP)
            if not f[0].isdigit():
                continue
            procs.setdefault(f[0], []).append({
                "pid": f[0], "proc": f[1],
                "start": f[2], "end": f[3], "flags": f[4],
                "off": f[5], "inode": f[8], "path": f[9],
            })
    return procs


def parse_pslist(path):
    """读 pslist：pid -> {comm, uid}，用于门禁分母 + S3 的人工复核提示。"""
    out = {}
    if not path:
        return out
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("Progress:") or line.count(SEP) < 4:
                continue
            f = line.rstrip("\n").split(SEP)
            if f[0].startswith("0x") and f[1].isdigit():
                out[f[1]] = {"comm": f[4], "uid": f[5] if len(f) > 5 else "-"}
    return out


def _count_pids_by_offset(path):
    """通用：数「第 1 列形如 0x.... 的 OFFSET、第 2 列为数字 PID」的行去重 PID 数。
    适用于 pslist 与 psscan（两者表结构一致）。"""
    pids = set()
    if not path:
        return pids
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("Progress:") or line.startswith("Volatility "):
                continue
            f = line.rstrip("\n").split(SEP)
            if len(f) >= 2 and f[0].startswith("0x") and f[1].isdigit():
                pids.add(f[1])
    return pids


def count_psscan_pids(path):
    """数 psscan 去重 PID 数。"""
    return len(_count_pids_by_offset(path))


def count_pslist_pids(path):
    """数 pslist 去重 PID 数。

    ★ 门禁分母必须用 pslist 而非 psscan：proc.Maps 与 pslist 同走 task_struct
      tasks 链表，而 psscan 含大量「已退出进程堆积」（实测 216 vs pslist 137，
      多出的 79 个全是僵尸/已回收）。用 psscan 作分母会把补丁后的正常覆盖度
      误判为「截断」（实测 28/216=13% 假 FAIL vs 28/137=20.4% 真水平）。
    ★ 但 pslist 仍含内核线程（task_struct.mm == NULL），须再扣 --kthreads（v3.2）。
    """
    return len(_count_pids_by_offset(path))


def parse_kthreads_tids(path):
    """读 linux.kthreads 输出：返回 TID 字符串集合。

    kthreads 表头（5 列，与 pslist 的 11 列不同，故单独解析）：
        TID  Thread Name  Handler Address  Module  Symbol
    内核线程是单线程实体，故其 TID == PID，可直接与 pslist 的 PID 相减。
    实测（139）：kthreads TID 218 个，全部 ⊆ pslist PID 254 ⇒ 扣除安全。
    """
    tids = set()
    if not path:
        return tids
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("Progress:") or line.startswith("Volatility "):
                continue
            f = line.rstrip("\n").split(SEP)
            if len(f) >= 2 and f[0].isdigit():
                tids.add(f[0])
    return tids


def is_pathless_exec(seg):
    return ("x" in seg["flags"]) and seg["inode"] == "0" and seg["path"] == "-"


def is_pathless_any(seg):
    return seg["inode"] == "0" and seg["path"] == "-"


def group_pathless(segs):
    groups, cur = [], []
    for s in segs:
        if is_pathless_any(s):
            cur.append(s)
        else:
            if cur:
                groups.append(cur)
                cur = []
    if cur:
        groups.append(cur)
    return groups


def image_groups(groups):
    """完整映像组：组内含 r-x 且含 rw-。"""
    out = []
    for g in groups:
        flags = [s["flags"] for s in g]
        if any(f.startswith("r-x") for f in flags) and any(f == "rw-" for f in flags):
            out.append(g)
    return out


def analyze(procs, pslist):
    findings = []
    for pid, segs in procs.items():
        cands = [s for s in segs if is_pathless_exec(s)]
        if not cands:
            continue
        groups = group_pathless(segs)
        imgs = image_groups(groups)
        if not imgs:
            # 只有零散 TXT 段 → LOW（自身主程序路径丢失）
            findings.append({
                "pid": pid, "proc": segs[0]["proc"], "level": "LOW",
                "reason": "仅零散路径丢失可执行段（自身主程序）",
                "groups": [], "pathless_exec_count": len(cands),
            })
            continue

        lowest = min(_gi(s["start"]) for s in segs)
        anomalies = [g for g in imgs if _gi(g[0]["start"]) != lowest]
        resolved_libs = len({s["path"] for s in segs
                             if s["inode"] != "0" and s["path"] not in (".", "-")})

        # S1 / S2
        if anomalies:
            findings.append({
                "pid": pid, "proc": segs[0]["proc"], "level": "HIGH",
                "reason": "S1: 非最低地址的映像组 %d 个（运行期加载的注入对象）" % len(anomalies),
                "groups": [{"base": g[0]["start"], "end": g[-1]["end"],
                            "layout": " → ".join(s["flags"] for s in g)} for g in anomalies],
                "pathless_exec_count": len(cands), "resolved_libs": resolved_libs,
            })
            continue
        if len(imgs) >= 2:
            findings.append({
                "pid": pid, "proc": segs[0]["proc"], "level": "HIGH",
                "reason": "S2: 多重映像组 %d 个" % len(imgs),
                "groups": [{"base": g[0]["start"], "end": g[-1]["end"],
                            "layout": " → ".join(s["flags"] for s in g)} for g in imgs],
                "pathless_exec_count": len(cands), "resolved_libs": resolved_libs,
            })
            continue

        # S3：仅 1 组且为最低地址 —— 可能是自身主程序，也可能是 memfd 载荷
        if resolved_libs <= S3_LIB_THRESHOLD:
            info = pslist.get(pid, {})
            uid = info.get("uid", "-")
            findings.append({
                "pid": pid, "proc": segs[0]["proc"], "level": "MEDIUM",
                "reason": "S3: 单一映像组 + 解析库仅 %d 个（无盘落地/静态链接候选，需人工复核 comm=%s uid=%s）"
                          % (resolved_libs, info.get("comm", segs[0]["proc"]), uid),
                "groups": [{"base": imgs[0][0]["start"], "end": imgs[0][-1]["end"],
                            "layout": " → ".join(s["flags"] for s in imgs[0])}],
                "pathless_exec_count": len(cands), "resolved_libs": resolved_libs,
            })
            continue

        findings.append({
            "pid": pid, "proc": segs[0]["proc"], "level": "LOW",
            "reason": "单一映像组且位于最低地址（自身主程序路径丢失），解析库 %d 个" % resolved_libs,
            "groups": [], "pathless_exec_count": len(cands), "resolved_libs": resolved_libs,
        })

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda x: (order[x["level"]], -x["pathless_exec_count"]))
    return findings


GATE_PASS, GATE_ADVISORY, GATE_FAIL = "PASS", "ADVISORY", "FAIL"


def gate_check(procs, pslist_path, min_ratio, kthreads_path=None, assume_kthread_heavy=False):
    """完整性门禁：判断 proc.Maps 输出是否被 is_valid() 崩溃截断。

    背景（实测）：
      未打补丁  maps.txt       : 10 / 137 进程 = 7.3%   ← 在第 10 个进程后整表中断
      已打补丁  maps_fixed.txt : 28 / 137 进程 = 20.4%  ← 3.10 上不再中断
      已打补丁  139 maps       : 35 /  36 进程 = 97.2%  ← 7.0 用户态口径（v3.2）

    ★ v3.2 分母修正：pslist 的 PID 里含内核线程（task_struct.mm == NULL，
      永不出现于 proc.Maps），必须扣除。扣法：
        有效分母 = pslist 去重 PID 集合 − kthreads TID 集合
      实测 kthreads TID ⊆ pslist PID，故扣除安全（139：254 − 218 = 36）。

    判据（返回 status ∈ {PASS, ADVISORY, FAIL}）：
      A. parsed < MIN_ABS_PARSED          → FAIL（绝对下界，必为截断）
      B. 有 --kthreads 且 ratio < min     → FAIL（用户态口径下的真·截断）
      C. 无 --kthreads 且 ratio < min
           C1. assume_kthread_heavy=False → FAIL（安全默认，绝不静默放行）
           C2. assume_kthread_heavy=True  → ADVISORY（操作者显式承担）
      D. 其余                            → PASS

    返回 (status, msg, stats)。
    """
    parsed = len(procs)
    plist = _count_pids_by_offset(pslist_path)
    total_raw = len(plist)

    if total_raw <= 0:
        status = GATE_PASS if parsed >= MIN_ABS_PARSED else GATE_FAIL
        msg = ("门禁降级：未提供 pslist，仅按绝对下界判定（解析 %d 进程，阈值 %d）"
               % (parsed, MIN_ABS_PARSED))
        return status, msg, {"parsed": parsed, "baseline_raw": 0,
                             "baseline": 0, "kthreads": 0, "ratio": None}

    ktids = parse_kthreads_tids(kthreads_path)
    k_hit = len(plist & ktids) if ktids else 0
    baseline = total_raw - k_hit
    if baseline <= 0:
        baseline = total_raw  # 保护：kthreads 文件异常时退回原分母

    ratio = parsed * 100.0 / baseline if baseline else 0.0
    stats = {"parsed": parsed, "baseline_raw": total_raw,
             "baseline": baseline, "kthreads": k_hit, "ratio": ratio}

    if parsed < MIN_ABS_PARSED:
        return GATE_FAIL, ("门禁 FAIL：proc.Maps 仅解析 %d 个进程（绝对下界 %d）"
                           "→ 极可能未打 is_valid() 补丁，本检测器的『零命中』不可采信"
                           % (parsed, MIN_ABS_PARSED)), stats

    if ratio < min_ratio:
        if k_hit > 0:
            return GATE_FAIL, ("门禁 FAIL：proc.Maps 覆盖 %d/%d 进程（%.1f%%，阈值 %d%%）"
                               "（分母已扣除 %d 个内核线程；原始 pslist %d）"
                               "→ 低于补丁后水平，极可能未打 is_valid() 补丁，"
                               "本检测器的『零命中』不可采信"
                               % (parsed, baseline, ratio, min_ratio, k_hit, total_raw)), stats
        if assume_kthread_heavy:
            return GATE_ADVISORY, ("门禁 ADVISORY：proc.Maps 覆盖 %d/%d 进程（%.1f%%，阈值 %d%%）"
                                   "→ 已按 --assume-kthread-heavy 降级。★ 结果可用但须人工确认"
                                   "『解析到的 %d 个进程』与真实用户态进程规模相符；"
                                   "否则应视为截断。建议生成 linux.kthreads 后加 --kthreads 复跑。"
                                   % (parsed, total_raw, ratio, min_ratio, parsed)), stats
        return GATE_FAIL, ("门禁 FAIL：proc.Maps 覆盖 %d/%d 进程（%.1f%%，阈值 %d%%）"
                           "→ 未提供 --kthreads，按安全默认判为『崩溃截断』（绝不静默放行）。"
                           "若本机确为内核线程占比高，请二选一："
                           "① 生成 linux.kthreads 后加 --kthreads（推荐，可确证分母）；"
                           "② 人工确认 %d 个进程与用户态规模相符后加 --assume-kthread-heavy 降级。"
                           % (parsed, total_raw, ratio, min_ratio, parsed)), stats

    extra = ""
    if k_hit > 0:
        extra = "（分母已扣除 %d 个内核线程；原始 pslist %d）" % (k_hit, total_raw)
    return GATE_PASS, ("门禁 PASS：proc.Maps 覆盖 %d/%d 进程（%.1f%%）%s"
                       % (parsed, baseline, ratio, extra)), stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("maps")
    ap.add_argument("--pslist", default=None, help="★ 门禁基准（去重 PID 全集）+ S3 复核")
    ap.add_argument("--kthreads", default=None,
                    help="★ v3.2：linux.kthreads 输出，用于从分母扣除内核线程"
                         "（task_struct.mm==NULL，永不出现于 proc.Maps）")
    ap.add_argument("--assume-kthread-heavy", action="store_true",
                    help="★ v3.2：无 --kthreads 时，把低覆盖度从 FAIL 降级为 ADVISORY。"
                         "仅在人工确认『解析进程数与真实用户态规模相符』后使用，默认关闭。")
    ap.add_argument("--psscan", default=None, help="备用（仅当无 pslist 时）；注意含已退出进程堆积")
    ap.add_argument("--min-ratio", type=int, default=DEFAULT_MIN_RATIO)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--min-level", default="LOW", choices=["HIGH", "MEDIUM", "LOW"])
    args = ap.parse_args()

    procs = parse_maps(args.maps)
    pslist = parse_pslist(args.pslist)
    # ★ 门禁基准优先 pslist；未给则退化用 psscan（并会在 msg 中说明偏差风险）
    base_path = args.pslist or args.psscan
    status, gate_msg, gate_stats = gate_check(procs, base_path, args.min_ratio,
                                              args.kthreads, args.assume_kthread_heavy)
    if args.pslist is None and args.psscan is not None:
        gate_msg += "  ⚠ 未提供 pslist，降级用 psscan 作分母（含已退出进程，比值会偏低）"
    findings = analyze(procs, pslist)
    allowed = {"HIGH": ["HIGH"], "MEDIUM": ["HIGH", "MEDIUM"],
               "LOW": ["HIGH", "MEDIUM", "LOW"]}[args.min_level]
    findings = [f for f in findings if f["level"] in allowed]

    ok = (status != GATE_FAIL)
    if args.json:
        print(json.dumps({"gate": {"status": status, "ok": ok, "msg": gate_msg,
                                   "stats": gate_stats},
                          "findings": findings}, ensure_ascii=False, indent=2))
        return {GATE_PASS: 0, GATE_ADVISORY: 4, GATE_FAIL: 3}[status]

    W = 80
    print("=" * W)
    print("路径丢失可执行映射组检测 v3.2（ir-kit 内嵌）— 结果（按风险降序）")
    print("输入: %s" % args.maps)
    if args.kthreads:
        print("内核线程过滤: %s" % args.kthreads)
    print("门禁: %s" % gate_msg)
    print("进程数: %d   命中: %d   其中 HIGH=%d MEDIUM=%d LOW=%d"
          % (len(procs), len(findings),
             sum(1 for f in findings if f["level"] == "HIGH"),
             sum(1 for f in findings if f["level"] == "MEDIUM"),
             sum(1 for f in findings if f["level"] == "LOW")))
    print("=" * W)
    if status == GATE_FAIL:
        print()
        print("⚠️  完整性门禁未通过 —— 下面的结果不可采信，请先打 is_valid() 补丁后重跑 proc.Maps。")
    elif status == GATE_ADVISORY:
        print()
        print("⚠️  门禁为 ADVISORY —— 结果可用，但分母未扣除内核线程，"
              "请补 linux.kthreads 输出后加 --kthreads 复跑确证。")
    for f in findings:
        print()
        print("[%s] PID %-6s %-16s %s" % (f["level"], f["pid"], f["proc"], f["reason"]))
        for g in f.get("groups", []):
            print("        ★ 映像组 %s .. %s   [%s]" % (g["base"], g["end"], g["layout"]))

    return {GATE_PASS: 0, GATE_ADVISORY: 4, GATE_FAIL: 3}[status]


if __name__ == "__main__":
    sys.exit(main())
