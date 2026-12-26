#!/usr/bin/env python
# -*- coding: utf-8 -*-
r"""
ir_remote.py — 应用侧远端取证入口（包装专家包内的 ir_remote_run.py）

职责边界（很重要）
------------------
· 本模块**不重造**远端逻辑：上传/执行/回拷/双钥匙全部由包内 `ir_remote_run.py` 负责。
· 本模块只做应用侧该做的事：
    ① 参数校验（授权标识必填、脚本名必填、通道参数齐备）
    ② 以正确形态调用（Git Bash 下强制走 base64 参数通道，避免路径被改写）
    ③ 把产出落到案件目录，并写哈希链记录（证据可复核）
    ④ **失败绝不静默**：rc≠0 或回拷 0 文件都判失败 —— 「rc=0 且零文件」是本项目实测过的坑

用法
----
    set IR_TARGET_PW=***                # 口令只走环境变量，不进命令行
    python ir_remote.py --case D:/cases/case-1 \
        --transport vmrun --vmx "E:\\vm\\Win10.vmx" --user admin \
        --script ir_evtlog_collect.ps1 --args "-OutDir C:\\Windows\\Temp\\e1 -LastMinutes 5" \
        --fetch-in-guest "C:\Windows\Temp\e1" --authorization "IR-2026-1207-xxx"

退出码：0 成功 · 1 远端失败 · 2 参数/环境错误 · 3 回拷为空
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "gate_proto"))
try:
    import gate_proto as G
except Exception as e:  # pragma: no cover
    sys.stderr.write("门禁核心不可用：%s\n" % e)
    raise

import paths

PKG = paths.pkg_root()          # ★ 统一走 paths：打包态自动切到 _MEIPASS/ir-kit-work
if not os.path.isdir(PKG):      # 开发态兜底（工程布局与发布布局不同）
    PKG = os.path.abspath(os.path.join(ROOT, "..", "ir-kit-work"))
REMOTE_RUN = os.path.join(PKG, "skills", "incident-response", "scripts", "ir_remote_run.py")

ALLOW_SCRIPTS_HINT = ("只读脚本白名单由包内 ir_remote_run.py 维护；"
                      "处置类脚本不在白名单内（设计如此），需走独立授权通道。")


def sha(s: str) -> str:
    import hashlib
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:16]


def count_files(d: str) -> int:
    n = 0
    for _, _, fs in os.walk(d):
        n += len(fs)
    return n


def snapshot(d: str) -> set:
    """记录目录下现有文件集合。

    ★ 必须比「本次新增」而不是「目录里现在有几个」：目标目录是复用的，
      上一轮留下的文件会让"回收 0 个"看起来像"回收 12 个"——本轮实测踩到过。
    """
    out = set()
    for root, _, fs in os.walk(d):
        for f in fs:
            out.add(os.path.join(root, f))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="应用侧远端取证入口")
    ap.add_argument("--case", required=True, help="案件目录（工作区，产物落此）")
    ap.add_argument("--transport", required=True, choices=["vmrun", "ssh", "winrm"])
    ap.add_argument("--vmx", default="", help="vmrun 通道：虚拟机 .vmx 路径")
    ap.add_argument("--host", default="", help="ssh/winrm 通道：目标主机")
    ap.add_argument("--user", default="", help="账号")
    ap.add_argument("--script", required=True, help="包内脚本文件名（须在白名单）")
    ap.add_argument("--args", default="", help="传给脚本的参数（原样，内部转 base64）")
    ap.add_argument("--fetch-in-guest", default="", help="执行后从客机回收的路径")
    ap.add_argument("--fetch-subdir", default="out/evidence", help="落盘到案件目录下的子目录")
    ap.add_argument("--remote-dir", default="C:\\Windows\\Temp", help="客机落地目录（须已存在）")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--authorization", required=True, help="授权标识（必填，会写进链）")
    a = ap.parse_args()

    if not os.environ.get("IR_TARGET_PW"):
        print("缺 IR_TARGET_PW 环境变量（口令只走环境变量，不进命令行）", file=sys.stderr)
        return 2
    if a.transport == "vmrun" and not a.vmx:
        print("vmrun 通道需要 --vmx", file=sys.stderr)
        return 2
    if a.transport in ("ssh", "winrm") and not a.host:
        print("%s 通道需要 --host" % a.transport, file=sys.stderr)
        return 2
    if not os.path.exists(REMOTE_RUN):
        print("找不到包内远程执行器：%s" % REMOTE_RUN, file=sys.stderr)
        return 2

    case = os.path.abspath(a.case)
    dst = os.path.join(case, a.fetch_subdir)
    os.makedirs(dst, exist_ok=True)
    audit = os.path.join(case, "audit.json")

    argv = [sys.executable, REMOTE_RUN, "--transport", a.transport,
            "--user", a.user, "--script", a.script,
            "--remote-dir", a.remote_dir, "--timeout", str(a.timeout),
            "--execute", "--authorization", a.authorization]
    if a.transport == "vmrun":
        argv += ["--vmx", a.vmx]
    else:
        argv += ["--host", a.host]
    if a.args:
        # ★ Git Bash 会改写含盘符的参数 ⇒ 一律走 base64 通道
        argv += ["--args-b64", base64.b64encode(a.args.encode("utf-8")).decode("ascii")]
    if a.fetch_in_guest:
        argv += ["--fetch", a.fetch_in_guest, "--fetch-to", dst]

    env = dict(os.environ)
    env.update({"MSYS_NO_PATHCONV": "1", "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"})
    before = snapshot(dst) if a.fetch_in_guest else set()
    print("· 下发 %s → %s（授权：%s）" % (a.script, a.vmx or a.host, a.authorization))
    try:
        p = subprocess.run(argv, cwd=HERE, shell=False, timeout=a.timeout + 60,
                           capture_output=True, env=env)
    except subprocess.TimeoutExpired:
        print("远端执行超时（%ds）" % (a.timeout + 60), file=sys.stderr)
        return 1

    out = p.stdout.decode("utf-8", "replace")
    err = p.stderr.decode("utf-8", "replace")
    tail = "\n".join(out.strip().splitlines()[-4:])
    print(tail)

    new_files = sorted(snapshot(dst) - before) if a.fetch_in_guest else []
    n = len(new_files)
    rec = G.chain_append(audit, "ir_remote_run",
                         {"transport": a.transport, "target": a.vmx or a.host,
                          "script": a.script, "authorization": a.authorization},
                         sha(out + err),
                         "rc=%d new_files=%d" % (p.returncode, n))
    print("· 链记录 seq=%s hash=%s · 本次新增 %d 个文件 → %s" % (rec["seq"], rec["hash"], n, dst))

    if p.returncode != 0:
        print("远端执行失败 rc=%d" % p.returncode, file=sys.stderr)
        if err.strip():
            print(err.strip()[-600:], file=sys.stderr)
        return 1
    if a.fetch_in_guest and n == 0:
        # ★ 本项目的实测坑：rc=0 但一个文件都没拷回来，曾被当成成功
        print("回拷为空：rc=0 但本次新增 0 个文件（%s）⇒ 判失败（rc=0≠成功）" % dst,
              file=sys.stderr)
        return 3
    print("· 完成")
    return 0


if __name__ == "__main__":
    sys.exit(main())
