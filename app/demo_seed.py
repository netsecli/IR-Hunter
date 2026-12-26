#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
demo_seed.py — 造一个真实案例给 WebUI 看（脚本化模型驱动，不联网）

为什么用它：没有 API key 也要能看到界面里的真数据——链、三态、覆盖账本、门禁裁决
全部来自真工具的真实输出，不是手工编的假 JSON。

用法：python demo_seed.py [--cases-root ./_cases]
"""
from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ir_agent as A  # noqa: E402


def tc(name, args, cid):
    return {"content": "", "tool_calls": [{"id": cid, "name": name, "arguments": args}]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases-root", default=os.path.join(HERE, "_cases"))
    a = ap.parse_args()

    pkg = os.path.abspath(os.path.join(HERE, "..", "..", "ir-kit-work"))
    case = os.path.join(os.path.abspath(a.cases_root), "case-demo-001")
    os.makedirs(case, exist_ok=True)

    with open(os.path.join(case, "报告.md"), "w", encoding="utf-8") as f:
        f.write("""# 应急响应报告（演示）

## 一、结论

1. 主机存在 4444 端口回连，符合 C2 心跳特征 —— **已证实**
2. 存在多出一个可远程登录的账号，疑似后门账户 —— **高度可疑**
3. 暂无数据外传证据 —— 待验证

## 二、证据

- 连接与进程：见证据链 T1
- 症状路由：见证据链 T2（S09 多出账号）

## 三、未覆盖

- 邮件网关：客户确认无该设备，本次不在范围
""")

    script = [
        tc("ir_judgment_search", {"query": "4444 端口 回连 C2 心跳", "limit": 3}, "c1"),
        tc("ir_case_route", {"symptom": "服务器上多了个陌生账号，能远程登录"}, "c2"),
        {"content": "结论：这是一起 C2 回连事件。", "tool_calls": []},   # 违规收口，应被拦
        tc("ir_submit_report", {
            "report_md": "报告.md",
            "claims": [
                {"id": "C1", "text": "存在 4444 端口回连，符合 C2 心跳特征",
                 "state": "confirmed", "cites": ["T1"]},
                {"id": "C2", "text": "多出一个可远程登录的账号，疑似后门账户",
                 "state": "suspected", "cites": ["T2"]},
                {"id": "C3", "text": "暂无数据外传证据", "state": "unverified", "cites": []},
            ],
            "coverage": {"classes": [
                {"name": "内存", "state": "read", "depth": "full"},
                {"name": "磁盘", "state": "partial", "depth": "仅 $MFT 与 USN"},
                {"name": "注册表", "state": "read", "depth": "full"},
                {"name": "网络流量", "state": "skipped", "reason": "现场无 PCAP，已确认抓包开关未开"},
                {"name": "邮件网关", "state": "skipped", "reason": "客户确认无该设备"},
            ]}}, "c3"),
        {"content": "已完成。", "tool_calls": []},
    ]

    ag = A.Agent(pkg, case, A.ScriptedProvider(script), verbose=True)
    r = ag.run("这台机器疑似被 C2 控制，帮我做一轮应急响应")
    print("\n结果：ok=%s · %s · 工具调用 %d 次 · 门禁再促 %d 次"
          % (r.get("ok"), r.get("reason"), ag.tool_calls, ag.nudges))
    print("案例目录：%s" % case)
    print("产物：%s" % ", ".join(sorted(os.listdir(case))))
    return 0 if r.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
