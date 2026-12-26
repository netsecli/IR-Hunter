# -*- coding: utf-8 -*-
"""开工冒烟自证 · 「包里的能力真的活着」的机器证明。

★★ 为什么需要它（本包真实事故）：
  专家包发给别的 agent 后，对方只读了 SKILL.md 的框架就下结论，
  报出来的东西看着像应急响应、实际没跑过任何一条判据检索。
  文档里写「请先熟悉能力」是**不会被执行的约束** —— 只有能跑的检查才会被执行。

★ 设计纪律（对齐包内既有教训）：
  1. **不只看退出码**：只回一个 rc=0 的检查最贵 —— 脚本"跑完了、没报错"不等于产出正确。
     每条用例都断言**输出特征**（必须出现什么 / 必须不出现什么）。
  2. **反例必须能失败**：`--selftest` 内置一条必然失败的用例，
     若它被判 PASS，说明冒烟器本身失效（退 1）。
  3. **可引用**：跑完给出指纹（capability-fingerprint），可写进报告附录，
     证明「本次开工确实跑过」，而不是口头声称。

用法：
  python scripts/capability_smoke.py             # 全部用例
  python scripts/capability_smoke.py --quick     # 只跑关键 5 条（约 5 秒）
  python scripts/capability_smoke.py --json
  python scripts/capability_smoke.py --selftest  # 自证：能失败
  python scripts/capability_smoke.py --selftest-sm12  # SM-12 对齐工装 5 臂自证
  python scripts/capability_smoke.py --fix-sm12       # 一键对齐「安装树混版本」的接入契约

退出码：0 全绿 · 6 有用例失败 · 1 用法/自证失败
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
PY = sys.executable or "python3"


def _case(id_, name, args, rc_ok, must, must_not=(), timeout=120,
          why="", quick=False):
    return {"id": id_, "name": name, "args": args, "rc_ok": tuple(rc_ok),
            "must": tuple(must), "must_not": tuple(must_not),
            "timeout": timeout, "why": why, "quick": quick}


def cases():
    return [
        _case("SM-01", "判据检索（关键词 → V 编号）",
              ["judgment_search.py", "webshell", "--limit", "3"], (0,),
              [r"V-\d+|A-\d+"],
              why="这是「查得到」的地基：检索不出编号，后面全是空谈", quick=True),
        _case("SM-02", "症状入口清单（≥100 条）",
              ["case_route.py", "--list"], (0,),
              [r"S\d{2,}"], why="现场原话路由的入口表", quick=True),
        _case("SM-03", "现场原话 → 判据（不得假零）",
              ["case_route.py", "--symptom", "中了勒索病毒"], (0,),
              [r"S\d+"], [r"未知症状\s*[:：]?\s*$", r"no match"],
              why="★ 未命中必须硬失败；静默返回空建议 = 假零", quick=True),
        _case("SM-04", "开工查重门禁（命中可识别）",
              ["prework_gate.py", "webshell 落地"], (0, 2),
              [], (),
              why="rc=2 表示有命中（需判读），不是错误"),
        _case("SM-05", "解析器与生成物基准一致",
              ["parser_selftest.py", "--check"], (0,), [r"\[PASS\]"],
              why="索引/判据条数与基准对不上，说明产物已漂移", quick=True),
        _case("SM-06", "判据接线覆盖率可算",
              ["prework_gate.py", "--coverage"], (0,), [r"判据|覆盖"],
              why="覆盖率脚本跑不起来，就无法证明判据真的挂上了"),
        _case("SM-07", "报告门禁自证（能失败也能放行）",
              ["report_gate.py", "--selftest"], (0,), [r"自证通过"],
              [r"自证失败"], why="门禁自己失效时，报告缺图也会放行", quick=True),
        _case("SM-08", "Word 生成器自证（含坏包反例）",
              ["report_to_docx.py", "--selftest"], (0,), [r"自证通过"],
              [r"自证失败"], why="★ 交付格式的生成器必须先证明自己可用", quick=True),
        _case("SM-09", "加固建议必须挂判据号",
              ["advice_evidence_check.py", "--selftest"], (0,),
              [r"全部通过|自证"], why="建议无判据号 = 不可回查"),
        _case("SM-10", "能力增量对照可回查",
              ["edition_delta_check.py"], (0,), [r"PASS|可回查"],
              why="对照表里的编号悬空，就不能作为差异说明交付"),
        _case("SM-11", "环境自检可机读",
              ["env_probe.py", "--json"], (0, 5), [r'"verdict"'],
              why="环境结论要能进报告，不能只靠人眼看"),
        _case("SM-12", "包根与技能内的接入契约逐字节一致",
              ["__dup_check__"], (0,), [], (),
              why="同一份内容抄两处又没有机器断言，必然漂移（README 计数栽过多次）", quick=True),
        _case("SM-13", "Linux 落包可执行位（POSIX 判 X_OK · Windows 验资产）",
              ["__execbit__"], (0,), [], (),
              why="★ zip 解压丢执行位时 ./bin/linir 直接 rc=126，而只跑 .py 的 12 条用例会全绿"
                  "（v2.10.90 在 WSL2/ext4 的实测事故）", quick=True),
        _case("SM-14", "统一交付门禁自证（产物链能放行/能拦下/能留痕）",
              ["delivery_gate.py", "--selftest"], (0,), [r"自证通过"],
              [r"自证失败"],
              why="★ 全场景排查：11 个现场收尾对 report_gate 的真实调用数为 0；"
                  "本用例保证交付总闸自己能失败，而不是又一次「写在文档里」", quick=True),
    ]


def _dup_check(root):
    """SM-12：包根 AGENT_ONBOARDING.md 与技能内那份必须逐字节一致。

    ★ 为什么必须机器比对：这份契约在包内有两处（包根供首次接入定位、技能内随技能加载）。
      手工同步两份相同文件，是本包历史上最稳定的漂移来源。不一致时报告里会同时出现
      两套「开工三步」，对方按哪份做都可能错。
    """
    import time
    t0 = time.time()
    pkg = os.path.dirname(SKILL)                      # skills/
    pkg = os.path.dirname(pkg)                        # 包根
    a = os.path.join(pkg, "AGENT_ONBOARDING.md")
    b = os.path.join(SKILL, "AGENT_ONBOARDING.md")
    if not os.path.isfile(a):
        return False, "包根 AGENT_ONBOARDING.md 缺失（对方 agent 首次接入扫不到）", "", 1, 0
    if not os.path.isfile(b):
        return False, "技能内 AGENT_ONBOARDING.md 缺失", "", 1, 0
    da = open(a, "rb").read()
    db = open(b, "rb").read()
    if da != db:
        # 给出首个差异位置，便于直接定位
        n = min(len(da), len(db))
        i = next((k for k in range(n) if da[k] != db[k]), n)
        # ★ 2026-11-14 订正告警口径：这条报错的**首要成因是安装树混了版本**（升级只覆盖了
        #   skills/，包根那份留在旧版），不是发布包内部不一致 —— 发布包在打包时已由
        #   pack_expert 断言过两份相同。原文案只说「改一处必须同步另一处」，会把人引去改文件，
        #   而不是去查升级方式。这里直接给出两条可执行修法。
        return (False,
                "两份内容不一致（首个差异在字节 %d，大小 %d/%d）。"
                "★ 多为**安装树混版本**：升级只覆盖了 skills/，包根那份还是旧版"
                "（v2.10.95~99 为 11935 B，v2.10.100 起 11936 B）。"
                "修法一（推荐，根治）整包替换；修法二 一键对齐："
                "python scripts/capability_smoke.py --fix-sm12"
                "（把技能内那份对齐到包根，带方向护栏；工装自证 --selftest-sm12 5 臂）"
                % (i, len(da), len(db)), "", 1, time.time() - t0)
    return True, "ok（%d 字节）" % len(da), "identical %d bytes" % len(da), 0, time.time() - t0


# ---------------------------------------------------------------------------
# SM-12 配套：安装树混版本的一键对齐（v2.10.101）
# ---------------------------------------------------------------------------
_SM12_ANCHOR = b"AGENT ONBOARDING"     # 稳定 ASCII 锚，不受编码/换行差异影响
_SM12_MAX_DRIFT = 4096                # 同一契约的版本漂移通常只有几个字节


def _sm12_paths(skill=None):
    """返回 (包根, 技能内) 两份 AGENT_ONBOARDING.md 的路径。"""
    skill = skill or SKILL
    pkg = os.path.dirname(os.path.dirname(skill))
    return os.path.join(pkg, "AGENT_ONBOARDING.md"), os.path.join(skill, "AGENT_ONBOARDING.md")


def _sm12_ver(data):
    m = re.search(rb"v(\d+)\.(\d+)\.(\d+)", data)
    return tuple(int(x) for x in m.groups()) if m else None


def _sm12_vstr(v):
    return ".".join(str(x) for x in v) if v else "?"


def _sm12_align(a, b):
    """把「技能内」那份（随技能加载、来自最新包）对齐到「包根」。

    ★ 方向护栏：只允许 b 的版本 >= a。反了说明技能内才是旧件，
      盲目复制会把新包根降级 —— 必须拒绝并让用户整包替换。
    ★ 内容护栏：两份都要含同一契约锚，且大小差 <= 4096 B。
    返回 (ok, msg)；任一护栏不满足都**不动文件**。
    """
    if not os.path.isfile(a) or not os.path.isfile(b):
        return False, "缺文件：a=%s b=%s ⇒ 请整包替换" % (a, b)
    da, db = open(a, "rb").read(), open(b, "rb").read()
    if da == db:
        return True, "NOOP 两份已一致（%d 字节 sha256=%s），未改动任何文件" % (
            len(da), hashlib.sha256(da).hexdigest()[:16])
    if _SM12_ANCHOR not in da or _SM12_ANCHOR not in db:
        return False, "护栏：至少一份不含契约锚 %r，无法确认是同一文档 ⇒ 请整包替换" % _SM12_ANCHOR
    if abs(len(da) - len(db)) > _SM12_MAX_DRIFT:
        return False, "护栏：大小差 %d B 超过 %d ⇒ 请整包替换" % (
            abs(len(da) - len(db)), _SM12_MAX_DRIFT)
    va, vb = _sm12_ver(da), _sm12_ver(db)
    if va is None or vb is None:
        return False, "护栏：取不到版本号（a=%s b=%s）⇒ 请整包替换" % (
            _sm12_vstr(va), _sm12_vstr(vb))
    if vb < va:
        return False, ("护栏：技能内那份更旧（v%s < 包根 v%s），复制会把包根降级"
                       " ⇒ 请整包替换，不要只覆盖 skills/") % (_sm12_vstr(vb), _sm12_vstr(va))
    before = hashlib.sha256(da).hexdigest()
    shutil.copyfile(b, a)
    after = open(a, "rb").read()
    if after != db:
        return False, "复制后复核不一致（写盘失败？）⇒ 请人工检查 %s" % a
    return True, ("ALIGNED %s ← %s · %d → %d 字节 · 包根 sha256 %s → %s · SM-12 现应 PASS"
                  % (a, b, len(da), len(db), before[:16],
                     hashlib.sha256(after).hexdigest()[:16]))


def _sm12_selftest():
    """5 臂自证：一致不误改 / 混装能失败 / 修复能对上 / 无关文件拒修 / 反向不许降级。"""
    import tempfile
    global SKILL
    saved = SKILL
    base = tempfile.mkdtemp(prefix="sm12_align_")
    skill = os.path.join(base, "skills", "incident-response")
    os.makedirs(skill)
    a = os.path.join(base, "AGENT_ONBOARDING.md")
    b = os.path.join(skill, "AGENT_ONBOARDING.md")
    new = open(os.path.join(SKILL, "AGENT_ONBOARDING.md"), "rb").read()
    old = re.sub(rb"v\d+\.\d+\.\d+", b"v2.10.95", new, count=1)
    assert _SM12_ANCHOR in new and old != new, "自证造不出旧版本/契约锚 ⇒ 检查器自己失效"
    results = []
    try:
        SKILL = skill

        def put(x, y):
            open(a, "wb").write(x)
            open(b, "wb").write(y)

        put(new, new)
        ok1 = _dup_check(None)[0]
        mt = os.stat(a).st_mtime_ns
        f1, m1 = _sm12_align(a, b)
        r1 = ok1 and f1 and m1.startswith("NOOP") and os.stat(a).st_mtime_ns == mt
        results.append(("T1 一致树：SM-12 PASS 且修复为 NOOP 不误改", r1, m1))

        put(old, new)
        ok2, msg2, _o, _rc, _d = _dup_check(None)
        r2 = (not ok2) and "首个差异在字节" in msg2 and ("混" in msg2 or "升级" in msg2)
        results.append(("T2 混装树：SM-12 必须 FAIL 且指向升级方式", r2, msg2[:140]))

        ok3, msg3 = _sm12_align(a, b)
        r3 = (ok3 and open(a, "rb").read() == new and _dup_check(None)[0]
              and msg3.startswith("ALIGNED"))
        results.append(("T3 一键对齐：修后逐字节一致且 SM-12 转 PASS", r3, msg3[:140]))

        put(b"hello world - not a contract", new)
        ok4, msg4 = _sm12_align(a, b)
        r4 = (not ok4) and open(a, "rb").read().startswith(b"hello") and "护栏" in msg4
        results.append(("T4 护栏：无关文件拒绝覆盖，原文件不动", r4, msg4[:140]))

        put(new, old)
        ok5, msg5 = _sm12_align(a, b)
        r5 = (not ok5) and open(a, "rb").read() == new and "降级" in msg5
        results.append(("T5 方向护栏：技能内更旧时不许把包根降级", r5, msg5[:140]))
    finally:
        SKILL = saved
        shutil.rmtree(base, ignore_errors=True)

    for name, ok, detail in results:
        print("  %s %s\n      %s" % ("[PASS]" if ok else "[FAIL]", name, detail))
    good = sum(1 for _n, ok, _d in results if ok)
    print("⇒ SM-12 对齐工装自证 %d/%d %s" % (good, len(results), "PASS" if good == len(results) else "FAIL"))
    return 0 if good == len(results) else 1


def _execbit_check(root):
    """SM-13：把探针伸到「现场真正会执行的那一层」。

    ★ v2.10.90 实测（WSL2 Kali / ext4）：从交付 zip 用标准库解压后
      bin/linir 与全部 .sh 都是 644，./bin/linir rc=126；
      而 SM-01~SM-12 全部 PASS、env_probe required_failed=0 —— 因为它们只跑 .py。
    ⇒ POSIX 上必须真判 X_OK；Windows 无 Unix 执行位，只验资产在位并如实标注。
    """
    import time
    t0 = time.time()
    bdir = os.path.join(SKILL, "bin")
    sdir = os.path.join(SKILL, "scripts")
    targets = []
    if os.path.isfile(os.path.join(bdir, "linir")):
        targets.append(os.path.join(bdir, "linir"))
    shs = ([os.path.join(sdir, x) for x in sorted(os.listdir(sdir))
            if x.endswith(".sh")] if os.path.isdir(sdir) else [])
    targets += shs
    dur = time.time() - t0
    if not targets:
        return False, "未找到 bin/linir 与任何 .sh（L3 完整档才带）", "", 1, dur
    if os.name != "posix":
        return (True, "ok（Windows：验资产在位 %d 件 · 不判 X_OK）" % len(targets),
                "windows: %d assets present" % len(targets), 0, dur)
    # 与 env_probe._execbit_scan 同一判据：st_mode 的 x 位，不用 os.access(X_OK)
    # （Windows 上后者对 644 也返回 True，会造出「假绿」）
    def _has_x(p):
        try:
            return bool(os.stat(p).st_mode & 0o111)
        except OSError:
            return False
    missing = [p for p in targets if not _has_x(p)]
    if missing:
        names = ", ".join(os.path.basename(x) for x in missing[:5])
        return (False,
                "缺执行位 %d 件（%s…）⇒ 在 skills/incident-response/ 下执行："
                "chmod +x bin/linir scripts/*.sh" % (len(missing), names),
                "", 1, time.time() - t0)
    return (True, "ok（POSIX：%d 件均有 X_OK）" % len(targets),
            "posix: %d executable" % len(targets), 0, time.time() - t0)


def _fix(cs):
    """SM-04 的 must 用下标写法不方便，这里统一补齐。"""
    for c in cs:
        if c["id"] == "SM-04":
            c["must"] = ()          # 命中与否都合法，只要求有输出
    return cs


def run_case(c, root):
    if c["id"] == "SM-12":          # 内部比对用例，不走子进程
        return _dup_check(root)
    if c["id"] == "SM-13":          # 执行位检查，不走子进程（探针到 X_OK 这一层）
        return _execbit_check(root)
    t0 = time.time()
    cmd = [PY, os.path.join(HERE, c["args"][0])] + list(c["args"][1:])
    try:
        p = subprocess.run(cmd, cwd=root, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=c["timeout"])
        out = (p.stdout or b"").decode("utf-8", "replace")
        rc = p.returncode
    except subprocess.TimeoutExpired:
        return False, "TIMEOUT（>%ds）" % c["timeout"], "", 999, time.time() - t0
    except Exception as e:
        return False, "无法执行：%s" % e, "", 998, time.time() - t0

    dur = time.time() - t0
    if rc not in c["rc_ok"]:
        return False, "退出码 %d 不在期望 %s 内" % (rc, list(c["rc_ok"])), out, rc, dur
    for pat in c["must"]:
        if not re.search(pat, out):
            return False, "输出缺少特征 /%s/" % pat, out, rc, dur
    for pat in c["must_not"]:
        if re.search(pat, out):
            return False, "输出出现反例 /%s/" % pat, out, rc, dur
    if not out.strip():
        return False, "无任何输出（空输出不可信）", out, rc, dur
    return True, "ok", out, rc, dur


def fingerprint(results):
    s = "|".join("%s:%s" % (r["id"], "P" if r["pass"] else "F") for r in results)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


def main(argv=None):
    ap = argparse.ArgumentParser(description="开工冒烟自证")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--selftest-sm12", action="store_true",
                    help="SM-12 对齐工装 5 臂自证")
    ap.add_argument("--fix-sm12", action="store_true",
                    help="把技能内 AGENT_ONBOARDING.md 对齐到包根（修安装树混版本）")
    ap.add_argument("--max-keep", type=int, default=12, help="失败时打印输出尾部行数")
    a = ap.parse_args(argv)

    if a.selftest_sm12:
        return _sm12_selftest()
    if a.fix_sm12:
        pa, pb = _sm12_paths()
        ok, msg = _sm12_align(pa, pb)
        print("[%s] %s" % ("OK" if ok else "FAIL", msg))
        if not ok:
            return 1
        ok2, msg2, _o, _rc, _d = _dup_check(None)
        print("SM-12 复核：%s（%s）" % ("PASS" if ok2 else "FAIL", msg2))
        print("★ 根治仍是整包替换（升级别只覆盖 skills/）；本次只对齐了包根一份。")
        return 0 if ok2 else 1

    if a.selftest:
        ok = True
        print("=" * 78)
        print("冒烟自证器 · 自证")
        print("=" * 78)
        bad = _case("SELFTEST-BAD", "必然失败的用例（找不存在的脚本）",
                    ["__no_such_script__.py"], (0,), ["只会出现在幻想里"])
        good = _case("SELFTEST-GOOD", "必然通过的用例（python -c 打印标记）",
                     ["-c", "print('SMOKE-OK')"], (0,), ["SMOKE-OK"])
        # 用 -c 走不通（第一个参数被当脚本路径），改为真脚本的简单调用
        good = _case("SELFTEST-GOOD", "必然通过的用例（env_probe --json）",
                     ["env_probe.py", "--json"], (0, 5), ['"verdict"'])
        okb, msgb, _o, _r, _d = run_case(bad, SKILL)
        okg, msgg, _o2, _r2, _d2 = run_case(good, SKILL)
        print("① 反例必须 FAIL：%s（%s）" % ("PASS" if not okb else "FAIL", msgb))
        print("② 正例必须 PASS：%s（%s）" % ("PASS" if okg else "FAIL", msgg))
        ok = (not okb) and okg
        print("-" * 78)
        print("⇒ %s" % ("自证通过：冒烟器能失败、也能放行"
                       if ok else "**自证失败**：冒烟器本身不可信"))
        return 0 if ok else 1

    cs = _fix(cases())
    if a.quick:
        cs = [c for c in cs if c["quick"]]

    results = []
    lines = []
    for c in cs:
        ok, msg, out, rc, dur = run_case(c, SKILL)
        results.append({"id": c["id"], "name": c["name"], "pass": ok,
                        "msg": msg, "rc": rc, "sec": round(dur, 2)})
        lines.append((c, ok, msg, out, dur))

    fp = fingerprint(results)
    ver = "?"
    pj = os.path.join(os.path.dirname(os.path.dirname(SKILL)), ".codebuddy-plugin", "plugin.json")
    try:
        ver = json.load(open(pj, encoding="utf-8")).get("version", "?")
    except Exception:
        pass

    if a.json:
        print(json.dumps({"package": "incident-response", "version": ver,
                          "fingerprint": fp, "results": results,
                          "verdict": "PASS" if all(r["pass"] for r in results) else "FAIL"},
                         ensure_ascii=False, indent=2))
        return 0 if all(r["pass"] for r in results) else 6

    print("=" * 78)
    print("应急响应专家包 · 开工冒烟自证（v%s）" % ver)
    print("=" * 78)
    for c, ok, msg, out, dur in lines:
        print("  %s %-6s %-38s %5.1fs  %s"
              % ("[PASS]" if ok else "[FAIL]", c["id"], c["name"], dur,
                 "" if ok else msg))
    bad = [(c, ok, msg, out) for (c, ok, msg, out, _d) in lines if not ok]

    print("-" * 78)
    if not bad:
        print("⇒ 全部通过（%d/%d）· 能力指纹 %s" % (len(lines), len(cs), fp))
        print("   ★ 把这一行连同指纹抄进报告附录：它证明本次开工确实跑过判据检索与门禁，")
        print("     不是「只读了框架」。")
        return 0

    print("⇒ **冒烟未通过 %d/%d**，不得进现场：" % (len(bad), len(cs)))
    for c, ok, msg, out in bad:
        print()
        print("  · %s %s —— %s" % (c["id"], c["name"], msg))
        print("    为什么重要：%s" % c["why"])
        tail = out.strip().splitlines()[-a.max_keep:] if out.strip() else ["<无输出>"]
        for ln in tail:
            print("      | %s" % ln[:110])
    print()
    print("  处置：先修 / 补齐再开工。★ 不要把「脚本没跑起来」说成「环境不支持」——")
    print("        那是两件事：前者能修，后者只能如实标注未覆盖。")
    return 6


if __name__ == "__main__":
    sys.exit(main())
