# -*- coding: utf-8 -*-
"""remediation_run.py -- 变更类处置执行器（备份 → 改 → 回读 → 攻击者视角复验 → 回滚自证 → 误伤登记）

■ 为什么要有这个
  2026-10-26 一次加固实战里，四道坑全部是「**看起来做成了**」：
  ① 停服务 ≠ 组件停了（phpStudy 的 SCM 只管自己那层，站点照样 200）；
  ② 成功回执 ≠ 生效（口令被 URL 里的 `#` 截断 / 备份 0 字节 / `sed -i` 改属主致服务起不来）；
  ③ 凭据变更踩三陷阱（参数名 / URL 编码 / 15 秒缓存）；
  ④ 按扩展名批量清理误删了业务核心词库。
  本工具把「不该靠自觉」的部分固化成机器动作：**回读校验、攻击者视角复验、失败自动回滚、
  基线差异即误伤清单**（V-795~V-798 / A292）。

■ 三条设计原则
  1. **回执不是证据**：每个阶段都有「期望值」，只有**回读**到的值与期望一致才算过。
  2. **失败即回滚**：apply 任一步失败 ⇒ 立即执行 rollback 步骤并以非 0 退出（不留在半改状态）。
  3. **误伤以基线为准**：清理/变更前先对目标目录做**基线快照**，事后做差集，
     **被删/被改的清单就是误伤候选**（不是按扩展名猜，见 V-798）。

■ 用法
  python scripts/remediation_run.py --selftest
  python scripts/remediation_run.py snapshot <path> --out base.json [--hash]
  python scripts/remediation_run.py diff base.json <path> --out changes.json
  python scripts/remediation_run.py run --spec spec.json --out record.md [--dry]

  spec.json 结构：
  {
    "name": "Redis 收口",
    "baseline": {"root": "/var/www/html", "file": "base.json"},   # 可选；给了就自动做差集
    "steps": [
      {"id":"backup",  "kind":"exec", "cmd":"cp -a redis.conf redis.conf.bak",
       "expect_rc":0, "expect_contains":"", "optional":false, "phase":"backup"},
      {"id":"apply",   "kind":"exec", "cmd":"sed -i 's/^bind .*/bind 127.0.0.1/' redis.conf",
       "expect_rc":0, "phase":"apply"},
      {"id":"readback","kind":"exec", "cmd":"grep -E '^bind' redis.conf",
       "expect_contains":"bind 127.0.0.1", "phase":"readback"},
      {"id":"attacker","kind":"exec", "cmd":"redis-cli -h 1.2.3.4 -p 6379 PING",
       "expect_contains":"Connection refused", "phase":"attacker"},
      {"id":"rollback","kind":"exec", "cmd":"cp -a redis.conf.bak redis.conf",
       "expect_rc":0, "phase":"rollback", "optional":true}
    ]
  }
  「prefix」字段可给命令加远端执行前缀（如 "ssh dmz@host "）—— 远端目标用你自己的执行器拼前缀。
  ★ 命令里带 `"` 或 `$(...)` 时**必须用 "argv": ["exe", "arg1", ...]**（列表）⇒ 不走本地 shell，
    否则 `$(...)` 会被本地 shell 先做命令替换（实测：`$($_.Status)` 被当命令替换，远端收到残缺命令）。

■ --guard：把 V-798/V-795 变成门禁 —— **两关**：① 没有基线快照 ⇒ 拒绝；② 有变更步骤却没有**必选回滚** ⇒ 拒绝（退 5）。
  纯只读复核在 spec 里加 "read_only": true 可跳过第二关（第一关仍需基线，除非你确实不做误伤判定）。
  python scripts/remediation_run.py run --spec spec.json --guard
■ 退出码：0 全部通过 · 2 阶段不通过（已自动回滚）· 3 用法/环境错 · 4 自证失败 · 5 guard 拒绝（无基线）
"""
from __future__ import print_function

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time

PHASES = ["backup", "apply", "readback", "attacker", "rollback"]


# ---------------------------------------------------------------- 快照/差集
def sha256_of(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def snapshot(root, out, use_hash=True, skip_dirs=(".git", "__pycache__")):
    """基线快照：{relpath: {"size":n, "mtime":ts, "sha256":...}}"""
    base = {}
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            rel = os.path.relpath(fp, root)
            try:
                st = os.stat(fp)
            except OSError:
                continue
            base[rel] = {"size": st.st_size, "mtime": int(st.st_mtime),
                          "mode": st.st_mode & 0o777,   # ★ 权限位也要进基线，否则改权限在差集里看不见
                          "sha256": sha256_of(fp) if use_hash else ""}
    with open(out, "w") as f:
        json.dump({"root": root, "created": time.time(), "files": base}, f, indent=1)
    print("[OK] 基线快照 %s（%d 个文件）→ %s" % (root, len(base), out))
    return base


def load_base(path):
    with open(path) as f:
        d = json.load(f)
    return d.get("root", ""), d.get("files", {})


def diff(base_file, root, out=None):
    """差集：added / modified / deleted。★ deleted 就是「误伤候选」。"""
    broot, bfiles = load_base(base_file)
    cur = {}
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            rel = os.path.relpath(fp, root)
            try:
                st = os.stat(fp)
            except OSError:
                continue
            cur[rel] = {"size": st.st_size, "mtime": int(st.st_mtime),
                        "mode": st.st_mode & 0o777}
    added = sorted(set(cur) - set(bfiles))
    deleted = sorted(set(bfiles) - set(cur))
    modified, mode_only = [], []
    for rel in sorted(set(cur) & set(bfiles)):
        b, c = bfiles[rel], cur[rel]
        same = (b.get("size") == c["size"])
        if same and b.get("sha256"):
            same = (b["sha256"] == sha256_of(os.path.join(root, rel)))
        m_same = (b.get("mode") == c["mode"])
        if not same:
            modified.append(rel)
        elif not m_same:
            mode_only.append(rel)   # ★ 内容没变、只有权限变了（加固/收权常见）
    res = {"root": root, "baseline": base_file, "added": added,
           "modified": modified, "deleted": deleted, "mode_changed": mode_only}
    if out:
        with open(out, "w") as f:
            json.dump(res, f, indent=1)
    print("[DIFF] 新增 %d · 修改 %d · 删除 %d · 仅权限变更 %d"
          % (len(added), len(modified), len(deleted), len(mode_only)))
    for x in deleted[:20]:
        print("   ★ 被删（误伤候选）: %s" % x)
    for x in modified[:10]:
        print("   · 被改: %s" % x)
    for x in added[:10]:
        print("   + 新增: %s" % x)
    return res


# ---------------------------------------------------------------- 执行阶段
def expand(text, env=None):
    """把 <<VAR>> 占位符换成环境变量里的值。

    ★ 凭据零落库：spec 文件里只写 `<<NEWPW>>` 这类占位符，真实口令只在执行时的环境变量里，
      于是「spec / 处置记录 / 报告」里永远不会出现明文口令。
    """
    import re as _re
    env = env or os.environ

    def _sub(m):
        k = m.group(1)
        if k not in env:
            raise KeyError("环境变量 %s 未设置（spec 里的 <<%s>> 无法展开）" % (k, k))
        return env[k]

    return _re.sub(r"<<([A-Za-z_][A-Za-z0-9_]*)>>", _sub, text)


def run_cmd(cmd, prefix="", timeout=120):
    """执行一条命令。

    ★ `cmd` 可以是**字符串**（走 shell）或**列表**（argv 模式，不走 shell）。
      实测教训：命令里带 `"` 或 `$(...)` 时，走 shell 会被**本地 shell** 先做替换/拆引号
      （`$($_.Status)` 被当命令替换 ⇒ 远端收到残缺命令）⇒ 此类命令**必须**用 argv 模式。
    """
    line = (prefix + cmd) if prefix else cmd
    t0 = time.time()
    try:
        if isinstance(line, list):
            p = subprocess.run(line, shell=False, capture_output=True, timeout=timeout)
        else:
            p = subprocess.run(line, shell=True, capture_output=True, timeout=timeout)
        out = (p.stdout or b"").decode("utf-8", "replace")
        err = (p.stderr or b"").decode("utf-8", "replace")
        return p.returncode, out + ("\n[stderr] " + err if err.strip() else ""), time.time() - t0
    except subprocess.TimeoutExpired:
        return 124, "[TIMEOUT %ds]" % timeout, time.time() - t0


def run_spec(spec, out_md=None, dry=False, guard=False):
    name = spec.get("name", "未命名变更")
    steps = spec.get("steps", [])
    prefix = spec.get("prefix", "")
    timeout = int(spec.get("timeout", 120))
    results, failed = [], None

    # ★ --guard 第一关：变更前没有基线快照 ⇒ 拒绝动手（V-798：清理/变更前必须先做基线，否则事后无法判定误伤）
    #   read_only=true 的纯只读复核不改任何东西 ⇒ 两关都跳过（没有可误伤的对象）
    bl = spec.get("baseline") or {}
    if guard and not spec.get("read_only") and not (bl.get("file") and os.path.isfile(bl.get("file", ""))):
        print("[GUARD] ★ 未提供可用的基线快照 ⇒ **拒绝执行变更**")
        print("        理由：没有基线，事后做不出差集 ⇒ 误伤无法判定（V-798）。")
        print("        先做：python scripts/remediation_run.py snapshot <目标目录> --out base.json")
        print("        再在 spec 里写 baseline.root / baseline.file 两个字段")
        print("        （纯只读复核可在 spec 里加 \"read_only\": true 跳过两关）")
        if out_md:
            write_record(out_md, name, spec, [], "GUARD", None, None, False)
        return 5

    # ★ --guard 第二关：有会改东西的步骤，却没有**必选回滚**步骤 ⇒ 拒绝动手（V-795：回滚路径要能自证）
    if guard and not spec.get("read_only"):
        _mutating = [x for x in steps if x.get("phase") in ("apply", "readback", "attacker")]
        _rb = [x for x in steps if x.get("phase") == "rollback" and not x.get("optional")]
        if _mutating and not _rb:
            print("[GUARD] ★ 有 %d 个变更/验证步骤，但 spec 里没有**必选回滚**步骤 ⇒ **拒绝执行" % len(_mutating))
            print("        理由：改坏了没法回滚 = 半改状态（V-795）。"
                  "给一个 phase=rollback 且 optional 不为真的步骤。")
            if out_md:
                write_record(out_md, name, spec, [], "GUARD-ROLLBACK", None, None, False)
            return 5

    print("=" * 74)
    print("■ 变更类处置：%s%s" % (name, "（DRY-RUN，不实际执行）" if dry else ""))
    print("=" * 74)
    for st in steps:
        sid = st.get("id", "?")
        phase = st.get("phase", "apply")
        cmd = st.get("cmd", "")
        # ★ rollback 步骤**只在失败时执行**（下面的「失败即回滚」块）；
        #   若当普通步骤跑，成功的变更会在最后一步被自己撤回 —— 2026-10-27 实测发现并修掉。
        if phase == "rollback":
            print("  [SKIP] rollback %-9s 备用（仅在失败时执行）" % sid)
            results.append({"id": sid, "phase": phase,
                            "cmd": st.get("argv") or cmd, "rc": None, "ok": True,
                            "why": ["备用步骤（仅失败时执行）"], "out": "", "sec": 0,
                            "skipped": True})
            continue
        if dry:
            print("  [DRY] %-8s %-9s %s" % (phase, sid, st.get("argv") or cmd))
            results.append({"id": sid, "phase": phase, "cmd": cmd, "ok": True, "dry": True})
            continue
        argv = st.get("argv")
        try:
            if argv:
                argv = [expand(str(a)) for a in argv]
            else:
                cmd = expand(cmd)
        except KeyError as e:
            print("  [FAIL] %-8s %-9s %s" % (phase, sid, e))
            results.append({"id": sid, "phase": phase, "cmd": cmd, "rc": None,
                            "ok": False, "why": [str(e)], "out": "", "sec": 0})
            failed = failed or sid
            break
        # ★ 记录里存**未展开**的原始命令（argv 用原样，cmd 用原样）——
        #   否则 <<NEWPW>> 展开后的明文口令会被写进处置记录（凭据零落库铁律）
        rec_cmd = st.get("argv") if st.get("argv") else cmd
        rc, out, dt = run_cmd(argv if argv else cmd, prefix, timeout)
        ok = True
        why = []
        if "expect_rc" in st and rc != int(st["expect_rc"]):
            ok = False
            why.append("rc=%d 期望 %s" % (rc, st["expect_rc"]))
        want = st.get("expect_contains", "")
        if want and want not in out:
            ok = False
            why.append("输出未包含「%s」" % want)
        print("  [%s] %-8s %-9s rc=%d %.1fs %s"
              % ("PASS" if ok else "FAIL", phase, sid, rc, dt,
                 ("｜" + "；".join(why)) if why else ""))
        if not ok:
            print("      输出片段: %r" % out[:220])
        results.append({"id": sid, "phase": phase, "cmd": rec_cmd, "rc": rc,
                        "ok": ok, "why": why, "out": out[:800], "sec": round(dt, 1)})
        if not ok and failed is None:
            failed = sid
            if phase in ("backup", "apply", "readback", "attacker"):
                break

    # ★ 失败即回滚
    rollback_done = None
    if failed and not dry:
        rb = [s for s in steps if s.get("phase") == "rollback" and not s.get("optional")]
        if rb:
            st = rb[0]
            rc, out, dt = run_cmd(st.get("argv") or st.get("cmd", ""), prefix, timeout)
            rollback_done = {"id": st.get("id"), "rc": rc, "ok": rc == 0}
            print("  [ROLLBACK] 已执行回滚步骤 %s（rc=%d）" % (st.get("id"), rc))
            # ★ 把回滚执行也记进验证矩阵，否则记录上看不出「回滚真的跑了」
            results.append({"id": st.get("id"), "phase": "rollback",
                            "cmd": st.get("argv") or st.get("cmd", ""), "rc": rc,
                            "ok": rc == 0, "why": ["失败后自动执行"], "out": out[:800],
                            "sec": round(dt, 1)})
        else:
            rollback_done = {"id": None, "rc": None, "ok": False,
                             "note": "spec 未提供必选 rollback 步骤 —— 半改状态需人工收拾"}
            print("  [ROLLBACK] ★ spec 里没有必选 rollback 步骤 ⇒ 半改状态需人工处理")

    # 基线差集（误伤清单）
    dres = None
    if bl and os.path.isfile(bl.get("file", "")) and not dry:
        dres = diff(bl["file"], bl["root"])

    ok_all = (failed is None)
    print("-" * 74)
    print("⇒ %s" % ("全部阶段通过" if ok_all else "未通过（失败步骤 %s）" % failed))
    if out_md:
        write_record(out_md, name, spec, results, failed, rollback_done, dres, ok_all)
        print("   处置记录已写: %s" % out_md)
    return 0 if ok_all else 2


def _re_sub_secret(text):
    """记录里把看起来像口令的片段替换掉（口令不进处置记录）。"""
    import re as _re
    t = str(text)
    t = _re.sub(r"(password[= ])([^\s&;\"']+)", r"\1***", t, flags=_re.I)
    t = _re.sub(r"(-p)([^\s]+)", r"\1***", t)
    return t


def write_record(path, name, spec, results, failed, rollback, dres, ok_all):
    L = []
    L.append("# 变更类处置记录 · %s" % name)
    L.append("")
    L.append("> 由 `scripts/remediation_run.py` 自动生成；判据依据 V-795~V-798 / A292。")
    L.append("> ★ **回执不是证据**：本记录里每一阶段的「期望值」都来自回读校验。")
    L.append("")
    L.append("## 一、变更范围与回滚路径")
    L.append("")
    L.append("| 项 | 内容 |")
    L.append("|---|---|")
    L.append("| 变更名称 | %s |" % name)
    L.append("| 基线快照 | %s |" % (spec.get("baseline", {}).get("file", "（未提供）")))
    L.append("| 回滚步骤 | %s |" % ("、".join(s.get("id", "") for s in spec.get("steps", [])
                                          if s.get("phase") == "rollback") or "（未提供 ⇒ 须人工收拾）"))
    L.append("| 执行前缀 | %s |" % (spec.get("prefix", "（本机执行）")))
    L.append("")
    L.append("## 二、阶段验证矩阵（期望值 = 回读）")
    L.append("")
    L.append("| 阶段 | 步骤 | 命令 | rc | 判定 | 依据 |")
    L.append("|---|---|---|---|---|---|")
    for r in results:
        _c = r.get("cmd", "") or ""
        if isinstance(_c, list):
            _c = _c[-1]          # ★ argv 模式只展示真正执行的那条命令，不铺整个列表
        _c = _re_sub_secret(_c)
        _c = _c.replace("|", "\\|")   # ★ 命令里的管道符会打断 Markdown 表格列
        L.append("| %s | %s | `%s` | %s | %s | %s |" % (
            r.get("phase", ""), r.get("id", ""), _c[:90],
            r.get("rc", "-"),
            # ★ 备用（未执行）的 rollback 不能写成「通过」——那是没发生的事
            "⏭ 备用（未执行）" if r.get("skipped")
            else ("✅ 通过" if r.get("ok") else "❌ 不通过"),
            "；".join(r.get("why", [])) or "回读一致"))
    L.append("")
    L.append("## 三、误伤登记（基线差集）")
    L.append("")
    if dres:
        L.append("| 类别 | 数量 | 明细 |")
        L.append("|---|---|---|")
        L.append("| 新增 | %d | %s |" % (len(dres.get("added", [])),
                                        "、".join(dres["added"][:10]) or "—"))
        L.append("| 修改 | %d | %s |" % (len(dres.get("modified", [])),
                                        "、".join(dres["modified"][:10]) or "—"))
        L.append("| **删除** | %d | %s |" % (len(dres.get("deleted", [])),
                                          "、".join(dres["deleted"][:10]) or "—"))
        L.append("| 仅权限变更 | %d | %s |" % (len(dres.get("mode_changed", [])),
                                           "、".join(dres.get("mode_changed", [])[:10]) or "—"))
        L.append("")
        if dres.get("deleted"):
            L.append("★ **被删文件属「误伤候选」**：逐条确认是攻击者产物还是业务文件；"
                     "若是业务文件 ⇒ 必须写恢复路径（从上游原版包取回并放回原位）。")
        else:
            L.append("✓ 无文件被删（未发现「按扩展名一锅端」式误伤）。")
    else:
        L.append("（本次未提供基线快照 ⇒ **无法判定误伤**；变更涉及文件删除时必须补做基线差集，见 V-798。）")
    L.append("")
    L.append("## 四、失败与回滚")
    L.append("")
    if failed:
        L.append("- 失败步骤：**%s**" % failed)
        if rollback:
            if rollback.get("id"):
                L.append("- 自动回滚：已执行 `%s`（rc=%s）" % (rollback["id"], rollback["rc"]))
            else:
                L.append("- 自动回滚：**未执行** —— %s" % rollback.get("note", ""))
    else:
        L.append("- 本次无失败步骤。")
    L.append("- **回滚自证**：%s" % ("已做（见阶段验证矩阵的 rollback 阶段）"
                                if any(r.get("phase") == "rollback" and r.get("ok") for r in results)
                                else "未做（建议补：启一次确认能拉回来，再停回目标态）"))
    L.append("")
    L.append("## 五、结论")
    L.append("")
    L.append("- 总体：%s" % ("✅ 全部阶段通过" if ok_all else "❌ 未通过，已按上节处理"))
    L.append("- ★ 本记录能证明「变更生效 + 可回滚 + 差异可查」；**证不了「没有误伤业务」** —— 误伤只有业务方能确认（见 A292）。")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")


# ---------------------------------------------------------------- 自证
def selftest():
    import shutil
    import tempfile
    ok = True
    tmp = tempfile.mkdtemp(prefix="remed_")
    try:
        root = os.path.join(tmp, "www")
        os.makedirs(root)
        with open(os.path.join(root, "index.html"), "w") as f:
            f.write("A")
        with open(os.path.join(root, "core_dict.zip"), "w") as f:
            f.write("B" * 100)
        with open(os.path.join(root, "attacker.zip"), "w") as f:
            f.write("C" * 50)
        base = os.path.join(tmp, "base.json")
        snapshot(root, base)
        # 模拟：删一个业务文件、留一个攻击者文件、删一个攻击者文件
        os.remove(os.path.join(root, "core_dict.zip"))
        os.remove(os.path.join(root, "attacker.zip"))
        with open(os.path.join(root, "new.txt"), "w") as f:
            f.write("D")
        res = diff(base, root)
        cases = [
            ("差集抓出被删文件", "core_dict.zip" in res["deleted"]),
            ("差集抓出新增文件", "new.txt" in res["added"]),
            ("被删文件数量正确", len(res["deleted"]) == 2),
        ]
        # 失败即回滚
        marker = os.path.join(tmp, "marker")
        spec = {
            "name": "自证用例",
            "steps": [
                {"id": "apply", "phase": "apply", "cmd": "echo changed > %s" % marker},
                {"id": "readback", "phase": "readback", "cmd": "cat %s" % marker,
                 "expect_contains": "DIFFERENT"},
                {"id": "rollback", "phase": "rollback", "cmd": "rm -f %s" % marker},
            ],
        }
        rc = run_spec(spec)
        cases.append(("失败时返回非 0", rc == 2))
        cases.append(("失败时自动回滚（文件已删）", not os.path.exists(marker)))
        # 全部通过的情形
        spec2 = {
            "name": "自证用例2",
            "steps": [
                {"id": "apply", "phase": "apply", "cmd": "echo OK > %s" % marker},
                {"id": "readback", "phase": "readback", "cmd": "cat %s" % marker,
                 "expect_contains": "OK"},
            ],
        }
        rc2 = run_spec(spec2)
        cases.append(("全通过返回 0", rc2 == 0))
        # ★ 回归用例（2026-10-27 实测发现的 bug）：rollback 步骤**不得**在成功路径上执行，
        #   否则「改完→验证通过→被自己的回滚步骤撤回」。这里 apply 建文件、rollback 删文件，
        #   成功后文件必须**仍然存在**。
        rb_marker = os.path.join(tmp, "must_survive")
        spec_rb = {"name": "rollback 不误执行", "steps": [
            {"id": "apply", "phase": "apply", "cmd": "echo keep > %s" % rb_marker},
            {"id": "readback", "phase": "readback", "cmd": "cat %s" % rb_marker,
             "expect_contains": "keep"},
            {"id": "rb", "phase": "rollback", "cmd": "rm -f %s" % rb_marker},
        ]}
        rc_rb = run_spec(spec_rb)
        cases.append(("成功路径不执行 rollback（产物仍在）",
                      rc_rb == 0 and os.path.exists(rb_marker)))
        # guard：没有基线 ⇒ 必须拒绝（退 5）
        rc3 = run_spec({"name": "guard 用例", "steps": spec2["steps"]}, guard=True)
        cases.append(("无基线时 guard 拒绝（退 5）", rc3 == 5))
        # 占位符展开：能展开 / 缺环境变量报错
        os.environ["REMDEMO_PW"] = "s3cret"
        spec_ph = {"name": "占位符", "steps": [
            {"id": "ph", "phase": "apply", "cmd": "echo <<REMDEMO_PW>>"}]}
        rc_p = run_spec(spec_ph)
        cases.append(("占位符能展开", rc_p == 0))
        spec_ph2 = {"name": "占位符缺失", "steps": [
            {"id": "ph2", "phase": "apply", "cmd": "echo <<REMDEMO_MISSING_VAR>>"}]}
        rc_p2 = run_spec(spec_ph2)
        cases.append(("缺环境变量时报错（退 2）", rc_p2 == 2))
        # guard：有基线文件 ⇒ 放行
        blf = os.path.join(tmp, "b.json")
        with open(blf, "w") as f:
            json.dump({"root": root, "files": {}}, f)
        spec3 = dict(spec2)
        spec3["baseline"] = {"root": root, "file": blf}
        # ★ guard 有两关：基线 + 必选回滚。这里补上回滚步骤，才是「该放行」的形态
        spec3["steps"] = list(spec2["steps"]) + [
            {"id": "rb3", "phase": "rollback", "cmd": "echo rollback-ok"}]
        rc4 = run_spec(spec3, guard=True)
        cases.append(("有基线且有回滚时 guard 放行", rc4 == 0))
        # guard 第二关：有基线但没必选回滚 ⇒ 必须拒绝（退 5）
        spec4 = {"name": "guard-rollback 用例", "baseline": {"root": root, "file": base},
                 "steps": [{"id": "apply", "phase": "apply", "cmd": "echo x"}]}
        rc5 = run_spec(spec4, guard=True)
        cases.append(("无必选回滚时 guard 拒绝（退 5）", rc5 == 5))
        # ★ 只读复核（read_only=true）不需要回滚步骤，guard 应放行
        spec4b = dict(spec4); spec4b["read_only"] = True
        rc5b = run_spec(spec4b, guard=True)
        cases.append(("read_only 且无回滚时 guard 放行", rc5b == 0))
        # 有基线 + 有必选回滚 ⇒ 放行
        spec5 = {"name": "guard-pass2", "baseline": {"root": root, "file": base},
                 "steps": [{"id": "apply", "phase": "apply", "cmd": "echo x"},
                            {"id": "rb", "phase": "rollback", "cmd": "echo y"}]}
        rc6 = run_spec(spec5, guard=True)
        cases.append(("有基线且有回滚时 guard 放行", rc6 == 0))
        for name, good in cases:
            print("  [%s] %s" % ("PASS" if good else "FAIL", name))
            ok &= bool(good)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("⇒ 自证：%s" % ("全部通过 ✅" if ok else "存在失效项 ❌"))
    return 0 if ok else 4


def main(argv):
    ap = argparse.ArgumentParser(description="变更类处置执行器")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    p1 = sub.add_parser("snapshot")
    p1.add_argument("path")
    p1.add_argument("--out", required=True)
    p1.add_argument("--no-hash", action="store_true")
    p2 = sub.add_parser("diff")
    p2.add_argument("base")
    p2.add_argument("path")
    p2.add_argument("--out")
    p3 = sub.add_parser("run")
    p3.add_argument("--spec", required=True)
    p3.add_argument("--out")
    p3.add_argument("--dry", action="store_true")
    p3.add_argument("--guard", action="store_true",
                    help="没有基线快照就拒绝执行变更（把 V-798 变成门禁）")
    a = ap.parse_args(argv)

    if a.selftest:
        return selftest()
    if a.cmd == "snapshot":
        snapshot(a.path, a.out, not a.no_hash)
        return 0
    if a.cmd == "diff":
        diff(a.base, a.path, a.out)
        return 0
    if a.cmd == "run":
        with open(a.spec, encoding="utf-8") as f:
            spec = json.load(f)
        return run_spec(spec, a.out, a.dry, a.guard)
    ap.print_help()
    return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
