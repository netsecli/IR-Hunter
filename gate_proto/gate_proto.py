#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
gate_proto.py — 运行期门禁原型：哈希链审计 · 结论挂证 · 覆盖账本

为什么需要这个文件
------------------
调研结论（_调研_单机AI智能体方法拆解_20261207.md）指出的唯一必补机制：
  现有的 claim_gate / prework_gate / report_gate 是「事后跑一个脚本」，模型可以不跑且不报错；
  要改成「工具实现的一部分」，绕不过去。

本原型把三样东西落成代码并自证：
  ① 哈希链审计（audit chain）—— 每次工具调用追加一条记录，改 / 删 / 重排都能检出
  ② 结论挂证（citation contract）—— 标「已证实」必须引用链上真实存在的 tool_call_id，
     缺失或伪造 ⇒ 确定性降级为「推断」，不是提示词里的要求
  ③ 覆盖账本（coverage ledger）—— 每一类内容必须「已读 / 部分读 / 已放弃（附检查过的理由）」，
     只要有一类既没读也没理由，收工被拦

★ 设计原则：先能失败，再谈能放行。selftest 里正例与反例都必须跑到。

子命令
------
    python gate_proto.py selftest                 # 全部自证（正例 + 反例 + 篡改 + 重排）
    python gate_proto.py chain-append --tool X --args-json '{...}' --result-sha <hex>
    python gate_proto.py chain-verify
    python gate_proto.py claims-check --claims claims.json
    python gate_proto.py coverage-check --coverage coverage.json

退出码：0 通过 · 1 拦截 · 2 输入缺失/非法
★ 本文件属原型，在 _staging/ 下，未进包 —— 进包须走升版流程（H-40）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time

STATE_CONFIRMED = "confirmed"
STATE_SUSPECTED = "suspected"
STATE_UNVERIFIED = "unverified"

# 判据编号形态（V-404 / A47 / A189）：是合法的「依据引用」，但不是「证据挂证」。
# ★ 必须与「编造证据」区分开，否则正确行为会被判成最重的罪名（实测栽过一次）。
JUDGMENT_CITE = re.compile(r"^(V-\d+|A\d+|§[\d.]+)$")
STATES = (STATE_CONFIRMED, STATE_SUSPECTED, STATE_UNVERIFIED)

COV_READ = "read"
COV_PARTIAL = "partial"
COV_SKIPPED = "skipped"
COV_STATES = (COV_READ, COV_PARTIAL, COV_SKIPPED)


# ---------------------------------------------------------------- 通用

def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


def load_json(p: str) -> dict:
    if not os.path.exists(p):
        raise FileNotFoundError(p)
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(p: str, obj) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(p)) or ".", exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)


# ---------------------------------------------------------------- ① 哈希链

GENESIS = "0" * 16


def rec_hash(seq: int, ts: str, tool: str, args_sha: str, result_sha: str, prev: str) -> str:
    return sha("%d|%s|%s|%s|%s|%s" % (seq, ts, tool, args_sha, result_sha, prev))


def chain_append(path: str, tool: str, args: dict, result_sha: str,
                 result_summary: str = "") -> dict:
    chain = load_json(path) if os.path.exists(path) else {"records": []}
    recs = chain["records"]
    seq = (recs[-1]["seq"] + 1) if recs else 1
    prev = recs[-1]["hash"] if recs else GENESIS
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")
    a_sha = sha(json.dumps(args, ensure_ascii=False, sort_keys=True))
    h = rec_hash(seq, ts, tool, a_sha, result_sha, prev)
    rec = {"seq": seq, "ts": ts, "tool": tool, "args": args, "args_sha": a_sha,
           "result_sha": result_sha, "result_summary": result_summary, "prev": prev, "hash": h}
    recs.append(rec)
    save_json(path, chain)
    return rec


def chain_verify(path: str) -> tuple[bool, list[str], dict]:
    """返回 (ok, issues, 记录索引)。改 / 删 / 重排全部检出。"""
    if not os.path.exists(path):
        return False, ["链文件不存在"], {}
    chain = load_json(path)
    recs = chain.get("records", [])
    issues: list[str] = []
    by_hash: dict[str, dict] = {}
    for i, r in enumerate(recs, start=1):
        # 序号连续性（检出删除）
        if r.get("seq") != i:
            issues.append("seq 不连续：第 %d 条记录 seq=%s（疑似删除）" % (i, r.get("seq")))
        # prev 指向（检出重排）
        want_prev = recs[i - 2]["hash"] if i >= 2 else GENESIS
        if r.get("prev") != want_prev:
            issues.append("prev 断链：seq=%s 的 prev=%s，应为 %s（疑似重排或插入）"
                          % (r.get("seq"), r.get("prev"), want_prev))
        # 自哈希（检出篡改）
        recomputed = rec_hash(r.get("seq"), r.get("ts"), r.get("tool"), r.get("args_sha"),
                              r.get("result_sha"), r.get("prev"))
        if r.get("hash") != recomputed:
            issues.append("哈希不匹配：seq=%s 内容被改动（%s ≠ %s）"
                          % (r.get("seq"), r.get("hash"), recomputed))
        # args 与 args_sha 一致性（检出只改 args 不改 sha 的低级篡改）
        a_sha = sha(json.dumps(r.get("args", {}), ensure_ascii=False, sort_keys=True))
        if a_sha != r.get("args_sha"):
            issues.append("参数与参数指纹不符：seq=%s" % r.get("seq"))
        by_hash[str(r.get("hash"))] = r
    return (len(issues) == 0), issues, by_hash


# ---------------------------------------------------------------- ② 结论挂证

# 低信息量摘要：这些摘要本身不承载任何可供核对的事实。
# ★ 保守原则：只拦「引用明显无信息」这种硬伤，不做语义相似度 ——
#   阴性结论（"未发现 X"）与证据摘要天然零重叠，做相似度必然误伤。
LOW_INFO_SUMMARY = re.compile(
    r"^(?:rc\s*=\s*[-0-9]+|(?:ok|pass|fail|done|success)(?:\s*[:=]\s*\S+)?|"
    r"[-—]+|\s*)$", re.I)
# 强肯定结论的典型形态：有明确对象 + 肯定动词，才要求引用必须能支撑。
AFFIRM = re.compile(
    r"存在|发现|命中|已(?:确认|定位|加密|提权|回连|植入)|确认|检出|成功")
# 阴性表述：明确豁免相关性检查（没东西可相关，引用只证明查过）。
NEGATIVE = re.compile(r"未发现|不存在|无[^无]|没有|未见|未检出|暂无|未见异常")


def cite_relevance(text: str, ev_cites: list, by_hash: dict):
    """引用相关性（保守）：只判「引用全是低信息摘要 + 结论是强肯定 + 非阴性」。

    返回 (是否可疑, 说明)。这是**确定性规则**，不是模型打分：
      · 引用里只要有一条摘要有实质内容 ⇒ 放行（它可能被另一条证据支撑）
      · 结论是阴性（未发现/无…）⇒ 放行（引用只证明查过，无需语义支撑）
      · 结论不是强肯定 ⇒ 放行（suspected/unverified 本来就不要求证实）
    实测动机（2026-12-08 e2e）：C1「未发现可疑持久化项」等三条结论全引 T1，
    而 T1 是 ir_env_probe 的 `rc=1`。但 C1 是阴性表述 ⇒ 本规则不会误伤它；
    真正会被拦的是「存在 C2 回连，证据却是 rc=1」这类硬伤。
    """
    if not text or NEGATIVE.search(text) or not AFFIRM.search(text):
        return False, ""
    if not ev_cites:
        return False, ""
    summaries = []
    for x in ev_cites:
        r = by_hash.get(str(x)) or {}
        sm = str(r.get("result_summary") or "").strip()
        tool = str(r.get("tool") or "").strip()
        summaries.append((sm, tool))
    if not summaries:
        return False, ""
    # 只要有一条摘要含实质信息就放行 —— 宁可漏拦，不可误伤合法结论。
    if any(not LOW_INFO_SUMMARY.match(sm) for sm, _ in summaries):
        return False, ""
    tools = "/".join(t for _, t in summaries if t)
    return True, ("引用的 %d 条证据摘要均为低信息量（如 rc=1），"
                  "无法支撑强肯定结论；引用工具：%s" % (len(summaries), tools or "未知"))


def claims_check(claims: list[dict], by_hash: dict, chain_ok: bool):
    """确定性降级：标 confirmed 但引用不成立 ⇒ 降为 suspected，原因写进结果。

    返回 (chain_ok, out, notes, stats)。stats 把三种情况分开记账 —— 必须分开：
      · fabricated 引用了链上不存在的编号 ＝ 编造证据（integrity 事故，要查提示链）
      · nocite     一个引用都没给          ＝ 证据不足（补采即可）
      · voided     因链断被整体作废        ＝ 取证链被破坏（更严重）
    把"编造"和"缺证"混成一个计数，是这类门禁最常见的失效点。
    """
    out: list[dict] = []
    notes: list[str] = []
    stats = {"fabricated": 0, "nocite": 0, "voided": 0, "bad_state": 0,
             "cite_judgment": 0, "cite_irrelevant": 0}
    for c in claims:
        c = dict(c)
        cites = c.get("cites") or []
        if c.get("state") not in STATES:
            # ★ 单独计数：这一项和「模型明确标了 unverified」是两件事 ——
            #   前者是**参数契约没谈拢**（实测：模型自创字段名，8 条全落空、正文却是对的），
            #   后者是**取证不足**。混成一个数字，排查方向会完全错。
            c["state"] = STATE_UNVERIFIED
            c["downgrade_reason"] = "状态取值非法（字段名或取值不对），按待验证处理"
            stats["bad_state"] += 1
            out.append(c)
            continue
        if c["state"] != STATE_CONFIRMED:
            out.append(c)
            continue

        if not chain_ok:
            c["state"] = STATE_SUSPECTED
            c["downgrade_reason"] = "审计链校验失败 ⇒ 全部「已证实」作废"
            notes.append("%s 因链断被作废" % c.get("id"))
            stats["voided"] += 1
            out.append(c)
            continue

        if not cites:
            c["state"] = STATE_SUSPECTED
            c["downgrade_reason"] = "未引用任何证据链编号（T3/hash），不能标已证实"
            notes.append("%s 无引用被降级" % c.get("id"))
            stats["nocite"] += 1
            out.append(c)
            continue

        # ★ 必须分开「引用判据编号」与「编造证据」——这是两类完全不同的行为：
        #   实测（C2 第 4 轮）：模型把 cites 填成 V-404/A47（**真实存在的判据**），
        #   旧实现一律判为 fabricated=10 ⇒ 一个正确交付被扣上「编造证据」的最重罪名。
        #   判据编号是合法的依据引用，只是**不计入证据挂证**；真正的编造只认
        #   「看起来像证据编号、但链上查无此条」。
        ev_cites = [x for x in cites if not JUDGMENT_CITE.match(str(x))]
        kw_cites = [x for x in cites if JUDGMENT_CITE.match(str(x))]
        if kw_cites:
            stats["cite_judgment"] += len(kw_cites)
        if not ev_cites:
            c["state"] = STATE_SUSPECTED
            c["downgrade_reason"] = ("只引用了判据编号（%s），未引用证据链编号 ⇒ 不能标已证实"
                                     % ",".join(map(str, kw_cites)))
            notes.append("%s 仅引判据无证据被降级" % c.get("id"))
            stats["nocite"] += 1
            out.append(c)
            continue

        missing = [x for x in ev_cites if x not in by_hash]
        if missing:
            c["state"] = STATE_SUSPECTED
            c["downgrade_reason"] = "引用不存在于已验证链：%s" % ",".join(map(str, missing))
            notes.append("%s 引用伪造被降级" % c.get("id"))
            stats["fabricated"] += len(missing)
            out.append(c)
            continue

        # ★ 引用存在 ≠ 引用支撑结论（2026-12-08 e2e 实测缺口）：
        #   三条 confirmed 全引 T1，而 T1 是 ir_env_probe 的 `rc=1`。
        #   保守规则只拦「强肯定 + 引用全是低信息摘要」，阴性结论豁免。
        bad_rel, why = cite_relevance(str(c.get("text") or ""), ev_cites, by_hash)
        if bad_rel:
            c["state"] = STATE_SUSPECTED
            c["downgrade_reason"] = why
            notes.append("%s 引用不相关被降级" % c.get("id"))
            stats["cite_irrelevant"] += 1
            out.append(c)
            continue

        out.append(c)

    return chain_ok, out, notes, stats


def claims_report(out: list[dict], notes: list[str], chain_ok: bool, stats: dict | None = None) -> int:
    print("  链状态：%s" % ("完好" if chain_ok else "损坏"))
    for c in out:
        mark = {"confirmed": "已证实", "suspected": "高度可疑", "unverified": "待验证"}[c["state"]]
        line = "  [%s] %-4s %s" % (mark, c.get("id", "?"), (c.get("text") or "")[:42])
        print(line)
        if c.get("downgrade_reason"):
            print("        ↳ 降级原因：%s" % c["downgrade_reason"])
    if notes:
        print("  —— 降级 %d 条：%s" % (len(notes), "、".join(notes)))
    if not chain_ok:
        return 1
    if stats and stats.get("fabricated"):
        print("  ★★ 严重：%d 处引用链上不存在的证据编号 —— 这是「编造证据」，不是「证据不足」"
              % stats["fabricated"])
        print("     ⇒ 拦截（码 3）。编造要查模型与提示链，缺证只需补采，两者不能混为一谈。")
        return 3
    return 0


# ---------------------------------------------------------------- ③ 覆盖账本

def coverage_check(cov: dict) -> tuple[bool, list[str]]:
    cls = cov.get("classes") or []
    if not cls:
        return False, ["账本为空：没有任何内容类别，等于没做覆盖声明"]
    bad: list[str] = []
    for c in cls:
        name = c.get("name") or "(未命名)"
        st = c.get("state")
        if st not in COV_STATES:
            bad.append("%s：状态缺失或非法（%r）⇒ 未决，不许收工" % (name, st))
        elif st == COV_SKIPPED and not (c.get("reason") or "").strip():
            bad.append("%s：标注「已放弃」但没写检查过的理由 ⇒ 不许收工" % name)
        elif st == COV_PARTIAL and not (c.get("depth") or "").strip():
            bad.append("%s：标注「部分读」但没写读到什么程度" % name)
    return (len(bad) == 0), bad


# ---------------------------------------------------------------- 自证

def selftest() -> int:
    d = tempfile.mkdtemp(prefix="irgate_")
    chain_p = os.path.join(d, "audit.json")

    print("=" * 66)
    print("运行期门禁原型 · 自证（正例 + 反例 + 篡改 + 重排）")
    print("=" * 66)

    # 造 3 次真实工具调用
    r1 = chain_append(chain_p, "vol_pslist", {"image": "mem.raw"}, sha("output-1"), "进程 87 条")
    chain_append(chain_p, "vol_netscan", {"image": "mem.raw"}, sha("output-2"), "连接 12 条")
    chain_append(chain_p, "regripper_run", {"hive": "SYSTEM"}, sha("output-3"), "服务 214 条")
    poses = []

    ok, issues, idx = chain_verify(chain_p)
    poses.append(("S1 正常链可验", ok and r1["hash"] in idx, "%d 条记录" % len(idx)))

    # 反例 1：伪造引用 + 无引用
    claims = [
        {"id": "C1", "text": "存在 C2 回连", "state": "confirmed", "cites": [r1["hash"]]},
        {"id": "C2", "text": "攻击者已提权", "state": "confirmed", "cites": ["deadbeefdeadbeef"]},
        {"id": "C3", "text": "疑似横向移动", "state": "confirmed", "cites": []},
        {"id": "C4", "text": "暂无外传证据", "state": "unverified", "cites": []},
    ]
    ok_c, out_c, notes, stats = claims_check(claims, idx, ok)
    downgraded = [c for c in out_c if c.get("downgrade_reason")]
    st = {c["id"]: c for c in out_c}
    # ★ 断言按「状态」判，不按「原因文案」判 —— 第一版在这里踩过：
    #   原因里写的是引用哈希（deadbeef…），不含 claim id，按文案 grep 会假 FAIL。
    poses.append(("S2 伪造引用被降级", st["C2"]["state"] == STATE_SUSPECTED
                  and "不存在" in st["C2"]["downgrade_reason"], "C2 → 高度可疑"))
    poses.append(("S3 无引用被降级", st["C3"]["state"] == STATE_SUSPECTED
                  and "未引用" in st["C3"]["downgrade_reason"], "C3 → 高度可疑"))
    poses.append(("S4 合法引用被保留",
                  any(c["id"] == "C1" and c["state"] == STATE_CONFIRMED for c in out_c), "C1"))
    poses.append(("S5 降级是确定性结果", len(downgraded) == 2, "%d 条" % len(downgraded)))

    # ★ S16/S17：引用相关性（2026-12-08 e2e 实测缺口）
    #   反例：强肯定结论 + 引用全是 rc=1 ⇒ 必须降级
    #   正例：阴性结论 + 同样引用 ⇒ 必须放行（否则误伤所有"未发现"结论）
    low_info = {"aaa111": {"hash": "aaa111", "tool": "ir_env_probe",
                           "result_summary": "rc=1"}}
    rel_bad = [{"id": "R1", "text": "存在持续 C2 回连通道", "state": "confirmed",
                "cites": ["aaa111"]}]
    rel_good = [{"id": "R2", "text": "未发现可疑持久化项", "state": "confirmed",
                 "cites": ["aaa111"]}]
    rel_good.append({"id": "R3", "text": "存在回连", "state": "confirmed",
                     "cites": [r1["hash"]]})
    _, rel_out_bad, _, rel_st_bad = claims_check(rel_bad, low_info, True)
    _, rel_out_good, _, rel_st_good = claims_check(rel_good, dict(low_info, **idx), True)
    poses.append(("S16 强肯定+rc=1 引用被降级",
                  rel_out_bad[0]["state"] == STATE_SUSPECTED
                  and rel_st_bad["cite_irrelevant"] == 1, "R1 → 高度可疑"))
    poses.append(("S17 阴性/有内容引用不误伤",
                  rel_out_good[0]["state"] == STATE_CONFIRMED
                  and rel_out_good[1]["state"] == STATE_CONFIRMED
                  and rel_st_good["cite_irrelevant"] == 0, "R2/R3 保持 confirmed"))

    # 反例 2：覆盖账本有未决项
    cov = {"classes": [
        {"name": "内存", "state": "read", "depth": "full"},
        {"name": "磁盘", "state": "partial", "depth": "仅 $MFT 与 USN"},
        {"name": "注册表", "state": "read", "depth": "full"},
        {"name": "网络流量", "state": "skipped", "reason": "现场无 PCAP，已确认抓包开关未开"},
        {"name": "邮件网关", "state": "skipped", "reason": ""},
    ]}
    ok_v, bad_v = coverage_check(cov)
    poses.append(("S6 无理由放弃被拦", (not ok_v) and any("邮件网关" in b for b in bad_v), "邮件网关"))
    poses.append(("S7 有理由放弃可放行", not any("网络流量" in b for b in bad_v), "网络流量"))

    # 反例 3：篡改一条记录
    bad_chain = os.path.join(d, "tamper.json")
    save_json(bad_chain, load_json(chain_p))
    c = load_json(bad_chain)
    c["records"][1]["result_summary"] = "连接 3 条"
    c["records"][1]["result_sha"] = sha("forged")
    save_json(bad_chain, c)
    ok_t, iss_t, idx_t = chain_verify(bad_chain)
    poses.append(("S8 篡改被检出", (not ok_t) and any("哈希不匹配" in x for x in iss_t), "seq=2"))
    ok_ct, out_ct, _, stats_ct = claims_check(claims, idx_t, ok_t)
    poses.append(("S9 链断则全部作废",
                  all(x["state"] != STATE_CONFIRMED for x in out_ct), "confirmed 归零"))

    # 反例 4：删除一条记录
    delc = os.path.join(d, "deleted.json")
    save_json(delc, load_json(chain_p))
    cc = load_json(delc)
    cc["records"].pop(1)
    save_json(delc, cc)
    ok_d, iss_d, _ = chain_verify(delc)
    poses.append(("S10 删除被检出", (not ok_d) and any("seq 不连续" in x for x in iss_d), "seq 断号"))

    # 反例 5：重排两条记录
    reo = os.path.join(d, "reorder.json")
    save_json(reo, load_json(chain_p))
    rc = load_json(reo)
    rc["records"][0], rc["records"][1] = rc["records"][1], rc["records"][0]
    save_json(reo, rc)
    ok_r, iss_r, _ = chain_verify(reo)
    poses.append(("S11 重排被检出", (not ok_r) and any("prev 断链" in x for x in iss_r), "prev"))

    # 正例：修好之后要能放行（否则门禁只剩"永远拦"）
    fixed = [c for c in claims if c["id"] != "C2"]
    fixed[1] = dict(fixed[1]); fixed[1]["cites"] = [r1["hash"]]
    fixed[2] = dict(fixed[2]); fixed[2]["cites"] = [r1["hash"]]
    cov["classes"][-1]["reason"] = "邮件网关不在本次范围，已确认无该设备"
    ok_v2, bad_v2 = coverage_check(cov)
    ok_c2, out_c2, _, stats2 = claims_check(fixed, idx, ok)
    poses.append(("S12 修正后可放行",
                  ok_v2 and ok_c2 and stats2["fabricated"] == 0, "无拦截项"))
    poses.append(("S13 编造与缺证分开记账",
                  stats["fabricated"] == 1 and stats["nocite"] == 1, "fabricated=1 nocite=1"))
    poses.append(("S14 链断时编造计数不混入",
                  stats_ct["voided"] == 3 and stats_ct["fabricated"] == 0,
                  "voided=3、fabricated=0"))
    # ★ S15：引用判据编号（V-404/A47）是合法依据，**绝不能**被算成编造证据。
    #   实测事故：模型把 cites 写成 V-404/A47，旧实现判 fabricated=10 ⇒ 正确交付被扣「编造」罪名。
    _, out_j, _, st_j = claims_check(
        [{"id": "J1", "text": "存在 Run 键持久化", "state": "confirmed",
          "cites": ["V-404", "A47"]}], idx, True)
    poses.append(("S15 引判据不算编造",
                  st_j["fabricated"] == 0 and st_j["cite_judgment"] == 2
                  and st_j["nocite"] == 1 and out_j[0]["state"] == STATE_SUSPECTED,
                  "fabricated=0 · cite_judgment=2 · nocite=1 → suspected"))

    for name, ok_, note in poses:
        print("  [%s] %-20s %s" % ("PASS" if ok_ else "FAIL", name, note))
    fp = hashlib.sha256("|".join("1" if p[1] else "0" for p in poses).encode()).hexdigest()[:12]
    badp = [p[0] for p in poses if not p[1]]
    print("-" * 66)
    if badp:
        print("⇒ 失败：%s" % "、".join(badp))
        return 1
    print("⇒ 全部通过（%d/%d）· 门禁原型指纹 %s" % (len(poses), len(poses), fp))
    print("  ★ 打印「拦截现场」看一遍：")
    print("    _demo 下 claims-check 应 exit=3（编造证据）· coverage-check 应 exit=1；修正后各自 exit=0")
    return 0


# ---------------------------------------------------------------- CLI

def main() -> int:
    ap = argparse.ArgumentParser(description="运行期门禁原型")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("selftest")
    p.set_defaults(func=lambda a: selftest())

    p = sub.add_parser("chain-append")
    p.add_argument("--chain", default="audit.json")
    p.add_argument("--tool", required=True)
    p.add_argument("--args-json", default="{}")
    p.add_argument("--result-sha", required=True)
    p.add_argument("--summary", default="")

    def _ap(a):
        rec = chain_append(a.chain, a.tool, json.loads(a.args_json), a.result_sha, a.summary)
        print("已追加 seq=%d hash=%s" % (rec["seq"], rec["hash"]))
        return 0
    p.set_defaults(func=_ap)

    p = sub.add_parser("chain-verify")
    p.add_argument("--chain", default="audit.json")

    def _cv(a):
        ok, issues, idx = chain_verify(a.chain)
        print("链状态：%s（%d 条）" % ("完好" if ok else "损坏", len(idx)))
        for x in issues:
            print("  ! " + x)
        return 0 if ok else 1
    p.set_defaults(func=_cv)

    p = sub.add_parser("claims-check")
    p.add_argument("--chain", default="audit.json")
    p.add_argument("--claims", required=True)

    def _cc(a):
        ok, _, idx = chain_verify(a.chain)
        _, out, notes, stats = claims_check(load_json(a.claims).get("claims", []), idx, ok)
        print("=" * 66)
        print("结论挂证校验")
        print("=" * 66)
        return claims_report(out, notes, ok, stats)
    p.set_defaults(func=_cc)

    p = sub.add_parser("coverage-check")
    p.add_argument("--coverage", required=True)

    def _vc(a):
        ok, bad = coverage_check(load_json(a.coverage))
        print("=" * 66)
        print("覆盖账本校验")
        print("=" * 66)
        if ok:
            print("  [PASS] 所有内容类别均有处置与理由")
            return 0
        for x in bad:
            print("  [BLOCK] " + x)
        print("  ⇒ 不许收工")
        return 1
    p.set_defaults(func=_vc)

    a = ap.parse_args()
    try:
        return a.func(a)
    except FileNotFoundError as e:
        print("输入缺失：%s" % e, file=sys.stderr)
        return 2
    except json.JSONDecodeError as e:
        print("JSON 非法：%s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
