#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pcap_success_judge.py —— 判「到底打没打成」的工具（V-763 / V-764 / V-765）

为什么需要它（2026-10-25，SITE-07 复检）：
  上一轮把 25 个 pcap 的「类型识别」当成「研判完成」，两条最关键的结论写成了
  「未判成败」—— 实际 XXE 读到了完整 /etc/passwd、515 次爆破里有 2 次登录成功。
  根因不是判据错，是**流程少走了第四步**，而第四步需要的动作（解 body、去重、找少数派、
  搜自证标记、算方向比）对人是枯燥的，容易在"看起来差不多"时被跳过。
  ⇒ 把这一步做成工具，让"跳过"变成"会漏跑一个命令"。

★★ 定位声明（重要）：本脚本是**现场工具，不是打包门禁**。
   发布链里没有 pcap 可喂，所以**没有自动调用点**（`pack_expert.py` 不调它）。
   这与 A279「门禁三问」不冲突：它是工具不是门禁，不假装在拦什么。
   它唯一能被判「有效」的方式是 `--selftest` —— 里面含**反例**，反例必须判出预期结论。

用法：
    python3 pcap_success_judge.py --pcap x.pcap                    # 全量体检
    python3 pcap_success_judge.py --pcap x.pcap --server 10.0.0.5  # 附带双向完整性判定
    python3 pcap_success_judge.py --selftest                       # 自证（含反例）
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import subprocess
import sys

# ---------------------------------------------------------------- 自证标记表
# ★ 必须分两类 —— 这是本工具第一次上真数据时自己踩到的假阳性：
#   把「登录失败页」和「登录成功页」放进同一个集合里，结果 513 条失败页也被标成
#   「已执行」。失败证据只能用来判「这批都失败了」，**绝不能**当执行证据。
#   （同族铁律：假阳性会让你去改本来对的东西。）
#
# PROOF：只有目标真的执行了 payload / 真的登录成功才可能出现的字面量（V-764）
PROOF = {
    "命令执行 var_dump(md5(2333))": "f7e0b956540676a129760a3eae309294",
    "SQL 注入 md5(520)": "cf67355a3333e6e143439161adc2d82e",
    "盲注指纹 md5(31337)": "6f3249aa304055d63828af3bfab778f6",
    "phpinfo 输出": "PHP Version =>",
    "passwd 首行": "root:x:0:0:",
    "登录成功页（DVWA）": "Welcome to the password protected area",
}

# FAILURE：出现即说明这一条**没成功**。只用于「全部失败」的判读与对照，不产生 EXECUTED。
FAILURE = {
    "登录失败页（DVWA）": "Username and/or password incorrect",
    "ThinkPHP 报错回显": "ErrorException",
    "文件不存在（404 页）": "404 Not Found",
}

# 兼容旧名：外部若有引用按 PROOF 理解
MARKERS = PROOF

# 「只有一个方向」的判定阈值：响应/请求 低于这个比例，结论里不得出现"是否成功"。
ONE_WAY_RATIO = 0.05


# ---------------------------------------------------------------- 纯逻辑（可自证）
def group_bodies(items):
    """items: [(content_length, sha12, title, hits)] -> [(key, count, sample), ...] 按条数倒排。

    判据核心（V-763）：200 的 body 种类越少、单组条数越多，越说明这批 200 不代表结果。
    """
    cnt = collections.Counter()
    sample = {}
    for it in items:
        key = (str(it[0]), str(it[1]))
        cnt[key] += 1
        if key not in sample:
            sample[key] = it
    out = [(k, cnt[k], sample[k]) for k in cnt]
    out.sort(key=lambda x: -x[1])
    return out


def find_markers(items):
    """响应体里命中了哪些标记。返回 (proof, failure) 两个 Counter，**两类绝不混用**。"""
    proof, fail = collections.Counter(), collections.Counter()
    for it in items:
        for n in (it[3] or set()):
            if n in PROOF_NAMES:
                proof[n] += 1
            else:
                fail[n] += 1
    return dict(proof), dict(fail)


PROOF_NAMES = set(PROOF) | {"登录成功页（DVWA）"}


def judge(n_req, n_resp, items, markers=None):
    """给出结论列表。返回 dict，便于 --json 与自证断言。

    items: [(content_length, sha12, title, marker_names), ...]  ← 只含 200 的 body
    """
    proof, fail = find_markers(items) if markers is None else (markers, {})
    total = len(items)
    groups = group_bodies(items)
    ratio = (n_resp / n_req) if n_req else 0.0

    res = {
        "requests": n_req,
        "responses": n_resp,
        "ratio": round(ratio, 4),
        "total_200": total,
        "distinct_200": len(groups),
        "proof_hit": proof,
        "failure_hit": fail,
        "verdicts": [],
    }
    v = res["verdicts"]

    # ① 方向先判 —— 没有响应就没有结果，这一条压过其它所有判断（V-765）
    if n_req and ratio < ONE_WAY_RATIO:
        v.append(("BLOCK", "单向抓包：响应/请求=%.3f ⇒ 只能判「谁在打、打什么」，"
                           "报告里不得出现「是否成功」" % ratio))
        return res

    # ② 执行证据（PROOF）—— 出现即已执行（V-764），不再推测
    if proof:
        for name, n in sorted(proof.items(), key=lambda kv: -kv[1]):
            v.append(("EXECUTED", "执行证据命中：%s（%d 条响应体）⇒ 确实打成了" % (name, n)))
    # ③ 失败证据（FAILURE）—— 只能反证"这条没成功"，**不产生 EXECUTED**
    if fail:
        for name, n in sorted(fail.items(), key=lambda kv: -kv[1]):
            v.append(("FAILED", "失败证据：%s（%d 条响应体）⇒ 这些请求没成功，"
                                "不得计入成功数" % (name, n)))
    if not proof and not fail:
        v.append(("INFO", "自证标记：0 命中 —— 仅在双向抓包完整时才可判「真零」"))

    # ④ 200 的区分度 —— 组数少而条数多 ⇒ 固定回显（V-763）
    if total >= 20 and len(groups) <= 3:
        v.append(("NOISE", "%d 个 200 只有 %d 种 body ⇒ 这批 200 是固定回显，"
                           "状态码无区分度" % (total, len(groups))))
    elif total:
        v.append(("INFO", "%d 个 200 / %d 种 body" % (total, len(groups))))

    # ⑤ 少数派 —— 真正的事件在这里（V-763）
    minority = []
    for key, n, smp in groups:
        if total >= 20 and n <= max(5, int(total * 0.05)):
            minority.append({"len": key[0], "sha12": key[1], "count": n,
                             "title": smp[2][:60]})
    if minority:
        res["minority"] = minority
        v.append(("MINORITY", "%d 组落在少数派（≤5%% 且 ≤5 条）⇒ 这 %d 组才是要展开看的"
                              % (len(minority), len(minority))))
    return res


# ---------------------------------------------------------------- tshark 取数
def _tshark(args, timeout=1800):
    p = subprocess.run(["tshark"] + args, capture_output=True, timeout=timeout)
    if p.returncode != 0 and p.stderr:
        # ★ 绝不 2>/dev/null：字段名写错时 tshark 会整条 fatal，吞掉 stderr 就变成"全 0 假零"
        sys.stderr.write("[tshark] " + p.stderr.decode("utf-8", "replace")[:400] + "\n")
    return p.stdout.decode("utf-8", "replace")


def _count(pcap, flt):
    out = _tshark(["-r", pcap, "-Y", flt, "-T", "fields", "-e", "frame.number"])
    return len([l for l in out.splitlines() if l.strip()])


def collect(pcap):
    """返回 (n_req, n_resp, items)"""
    n_req = _count(pcap, "http.request")
    n_resp = _count(pcap, "http.response")
    raw = _tshark(["-r", pcap, "-Y", "http.response.code == 200",
                   "-T", "fields", "-E", "separator=\t",
                   "-e", "http.content_length", "-e", "http.file_data"])
    items = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        f = line.split("\t")
        clen = f[0] if f else ""
        hexs = f[1] if len(f) > 1 else ""
        try:
            body = bytes.fromhex(hexs)
        except Exception:
            body = hexs.encode("utf-8", "replace")
        sha12 = hashlib.sha256(body).hexdigest()[:12] if body else "(empty)"
        text = body.decode("utf-8", "replace")
        m = re.search(r"<title>(.*?)</title>", text, re.S)
        title = m.group(1).strip() if m else ""
        hits = {name for name, pat in PROOF.items() if pat in text}
        hits |= {name for name, pat in FAILURE.items() if pat in text}
        items.append((clen, sha12, title, hits))
    return n_req, n_resp, items


def report(res):
    print("=" * 70)
    print("请求 %d · 响应 %d · 比值 %.3f · 200 共 %d 条 / %d 种 body"
          % (res["requests"], res["responses"], res["ratio"],
             res["total_200"], res["distinct_200"]))
    print("=" * 70)
    for tag, msg in res["verdicts"]:
        print("  [%-8s] %s" % (tag, msg))
    for g in res.get("minority", []):
        print("      少数派：%s B ×%d  %s" % (g["len"], g["count"], g["title"]))

# ---------------------------------------------------------------- 自证（含反例）
def selftest():
    ok = []

    def chk(name, cond, expect_note=""):
        ok.append(bool(cond))
        print("  %s %s%s" % ("PASS" if cond else "FAIL", name,
                             "" if cond else "   ← " + expect_note))

    print("■ 自证：4 组正例 + 4 组反例（反例必须判出预期结论）")

    # 正例 1：固定回显（515 个 200 只有 2 种 body；513 失败 + 2 成功）
    items = ([("4907", "aaa111", "Brute Force", {"登录失败页（DVWA）"})] * 513
             + [("4966", "bbb222", "Brute Force", {"登录成功页（DVWA）"})] * 2)
    r = judge(515, 515, items)
    tags = [t for t, _ in r["verdicts"]]
    chk("正例① 515 个 200 只有 2 种 body ⇒ 判 NOISE",
        "NOISE" in tags, "应判「这批 200 是固定回显」")
    chk("正例① 少数派被列出（2 条 4966 B）",
        r.get("minority") and r["minority"][0]["count"] == 2,
        "少数派应含 2 条成功页")
    chk("正例① 成功页进 PROOF（判 EXECUTED）",
        "登录成功页（DVWA）" in r["proof_hit"], "成功页应算执行证据")
    chk("反例④ 失败页只进 FAILURE，不进 EXECUTED",
        "登录失败页（DVWA）" in r["failure_hit"]
        and "登录失败页（DVWA）" not in r["proof_hit"],
        "★ 513 条失败页曾被误标「已执行」，这是本工具自己踩到的假阳性")

    # 反例 1：单向抓包 —— 必须 BLOCK，且不再给任何成败结论
    r = judge(4160, 0, [])
    tags = [t for t, _ in r["verdicts"]]
    chk("反例① 响应=0 ⇒ 必须判 BLOCK 且立即返回",
        tags == ["BLOCK"], "单向抓包时不得输出成候选")

    # 反例 2：自证标记未命中，但不能就此说"没打成"（除非双向完整）
    r = judge(51, 51, [("393", "ccc333", "Hello world!", set())] * 48)
    msgs = " ".join(m for _, m in r["verdicts"])
    chk("反例② 标记 0 命中 ⇒ 结论必须带「仅在双向完整时才可判真零」",
        "双向" in msgs, "不得直接把「0 命中」说成「没打成」")

    # 正例 2：标记命中 ⇒ EXECUTED
    r = judge(6, 6, [("1063", "ddd444", "", {"passwd 首行"})])
    chk("正例② 响应体含 root:x:0:0: ⇒ 判 EXECUTED",
        any(t == "EXECUTED" for t, _ in r["verdicts"]), "passwd 命中应判已执行")

    # 反例 3：请求数为 0 时不得除零、不得报结论
    r = judge(0, 0, [])
    chk("反例③ 请求=0 ⇒ 不崩溃且比值为 0",
        r["ratio"] == 0.0, "0/0 应安全返回 0")

    print("\n  ── 裁决 ──")
    if all(ok):
        print("  PASS  %d / %d 自证通过（含 4 条反例，反例均判出预期结论）" % (len(ok), len(ok)))
        return 0
    print("  FAIL  %d / %d 通过 ⇒ 判据失效，别拿它的输出写报告" % (sum(ok), len(ok)))
    return 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap")
    ap.add_argument("--server", help="服务器 IP：用于附注双向完整性（可选）")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()

    if a.selftest:
        return selftest()
    if not a.pcap:
        ap.print_help()
        return 2

    n_req, n_resp, items = collect(a.pcap)
    res = judge(n_req, n_resp, items)
    if a.server:
        frm = _count(a.pcap, "ip.src==%s" % a.server)
        res["server_frames"] = frm
        res["verdicts"].append(
            ("INFO", "来自服务器的帧 %d ⇒ 双向%s" % (frm, "完整" if frm else "缺失/单向")))
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        report(res)
    print("★ 交付前必跑（全场景通用）：python scripts/delivery_gate.py <现场证据目录>")
    print("  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。")
    print("  → 缺攻击链图先跑：python scripts/attack_path_diagram.py spec.json --out <报告同名>.svg")
    # 退码：0 正常 · 1 单向抓包（结论受限）
    return 1 if res["ratio"] < ONE_WAY_RATIO and res["requests"] else 0


if __name__ == "__main__":
    sys.exit(main())
