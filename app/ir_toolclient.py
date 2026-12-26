# -*- coding: utf-8 -*-
"""平台侧工具客户端：与 ir_mcp_server.call_tool 同签名。

分流规则（Stage 1）：
  * IR_TOOLS_URL 未设  -> 直接 core.call_tool（单容器档，行为完全不变）
  * IR_TOOLS_URL 已设  -> 只对 REMOTE_WHITELIST 里的采集/执行类工具转发到工具容器；
                          其余（判据检索/证据检索/提交报告/各门禁/链图/路由/探针）本地执行
  * 转发失败（连不上/401/超时）-> 返回 ok:false「工具容器不可达」，**严禁静默回落本地**

每次转发写一条审计 tool.remote，带 tool / elapsed / code。
"""
import json
import os
import urllib.error
import urllib.request

REMOTE_WHITELIST = {
    "ir_triage_lin", "ir_collect", "ir_linir_triage",
    "ir_mft_scan",
    "ir_pcap_success_judge", "ir_wef_check", "ir_remote_run",
    "ir_flag_scan", "ir_kysec_log", "ir_av_surface_check",
}

# v1.5.3：这三个是「Windows 本机专属」采集工具（依赖 PowerShell / 注册表 / WMI）。
# 平台容器与工具容器都是 Linux，转发过去只会秒失败（code=1 elapsed=0.00s），
# 模型会白烧 2~3 个回合试错 —— 这里直接返回「可执行的替代指引」，不算失败也不算成功。
WINDOWS_LOCAL_ONLY = {
    "ir_collect_win": "01-triage-win.ps1（系统/进程/网络/服务/自启动/账号只读快照）",
    "ir_evtlog_collect": "ir_evtlog_collect.ps1（按天导出事件日志 evtx）",
    "ir_persist_collect": "ir_persist_collect.ps1（九类持久化面基线）",
}

_DEFAULT_TIMEOUT = 300
# v1.5.3：按工具差异化超时（Windows evtx 导出实测 90s+，180s 会误杀；见 STATE §30）
_TIMEOUT_BY_TOOL = {
    "ir_remote_run": 900,
    "ir_evtlog_collect": 900,
    "ir_persist_collect": 600,
    "ir_mft_scan": 900,
    "ir_triage_lin": 600,
    "ir_collect": 600,
    "ir_linir_triage": 600,
}
_MAX_TIMEOUT = 1800


def _windows_local_hint(name):
    """Windows 本机专属工具在 Linux 上的替代指引（让模型换策略，而不是重试）。"""
    script = WINDOWS_LOCAL_ONLY.get(name) or ""
    extra = ""
    if name == "ir_evtlog_collect":
        extra = ("\n★ evtlog 默认 12 个通道一起采很慢——瓶颈是 WinRM 回拷大 evtx（导出本身很快，Security 7 天 21MB 仅 0.8s）。"
                 "用 -Channels 分批下发、窗口尽量小（-Days 1 或 -LastMinutes），并把 timeout 设到 1800；"
                 "脚本的 -ChannelTimeoutSec（默认 180s）给每个通道单独导出计时，超时通道标 TIMEOUT 并继续下一通道。"
                 "v1.5.39 起 WinRM 回拷在目标机侧自动 zip 打包（≥256KB 的目录，实测 21MB→1.75MB）再传、本地自动解压，无需额外参数。")
    return ("本工具只能在 Windows 本机执行（依赖 PowerShell / 注册表 / WMI），"
            "当前平台运行在 Linux（平台容器 + 采集容器 irhunter-tool 都是 Linux），"
            "所以这里不会执行它，也不需要重试。\n"
            "请改用远程采集通道，把同一份脚本下发到目标 Windows 机：\n"
            "  ir_remote_run --transport winrm --host <目标机IP> --user <登录账号> "
            "--script %s --remote-dir 'C:\\Windows\\Temp' --fetch '<远端产出目录>' --execute\n"
            "采集产物会回拷到案件 out/ 下；随后用 ir_evidence_grep / ir_judgment_search 分析产物，"
            "不要再调用本工具。" % (script or "01-triage-win.ps1")) + extra


def _core():
    import ir_mcp_server as core
    return core


def tools_url():
    return (os.environ.get("IR_TOOLS_URL") or "").strip()


def remote_enabled():
    return bool(tools_url())


def _audit_remote(audit, name, elapsed, code):
    """写一条 tool.remote 到平台审计链；写不进去不影响主流程。"""
    try:
        core = _core()
        core.G.chain_append(audit, "tool.remote",
                            {"tool": name, "elapsed": elapsed, "code": code},
                            "", "code=%s elapsed=%.2fs" % (code, elapsed))
    except Exception:  # noqa: BLE001
        pass


def _forward(name, args, workdir, timeout):
    """POST /exec 到工具容器。任何失败都返回不可达，不回落本地。"""
    import time
    base = tools_url().rstrip("/")
    payload = {"name": name, "args": args, "workdir": workdir,
               "timeout": int(timeout or _DEFAULT_TIMEOUT)}
    # ★ v1.5.4 回归修复（致命）：目标机口令必须随 payload 送进工具容器——
    #   tools/toolsvc/server.py 读的是 body["env"]["IR_TARGET_PW"]。
    #   8a92775 重构超时分支时把这两行弄丢 ⇒ 所有远程采集 rc=2 秒失败（Windows 与 Linux 同时挂）。
    #   口令只从环境变量读，顺手 strip CR/LF（网页粘贴常带换行，那会变成「口令明明对却登不上」）。
    #   除 IR_TARGET_PW 外不要加任何 env。
    _pw = (os.environ.get("IR_TARGET_PW") or "").strip("\r\n")
    if _pw:
        payload["env"] = {"IR_TARGET_PW": _pw}
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        base + "/exec", data=data, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + (os.environ.get("IR_TOOL_TOKEN") or "")})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=payload["timeout"] + 30) as resp:
            body = json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        try:
            detail = e.read().decode("utf-8", "replace")[:200]
        except Exception:  # noqa: BLE001
            detail = ""
        return {"isError": True, "remote": True, "rc": 1,
                "text": "工具容器不可达：HTTP %s %s" % (e.code, detail)}
    except Exception as e:  # noqa: BLE001  连不上 / 超时 / 解析失败
        return {"isError": True, "remote": True, "rc": 1,
                "text": "工具容器不可达：%s: %s" % (type(e).__name__, e)}
    elapsed = body.get("elapsed")
    if elapsed is None:
        elapsed = round(time.time() - t0, 3)
    code = int(body.get("code") or 0)
    # v1.5.3：超时（124）与失败要分开讲清楚，否则模型只会原样重试到回合耗尽
    if code == 124:
        return {"isError": True, "remote": True, "rc": 124, "timeout": True,
                "elapsed": elapsed,
                "text": "⏱ 执行超时（%ds）：%s\n"
                        "这不是「采集失败」，而是没跑完。请换策略，不要原样重试：\n"
                        "  · 缩小范围：只取最近 1~2 天事件日志、或限定 --fetch 目录\n"
                        "  · 拆步：先跑 01-triage-win.ps1 出快照，再单独导出事件日志\n"
                        "  · 确实需要更久时，在参数里给 _timeout（上限 %ds）"
                        % (int(timeout), name, _MAX_TIMEOUT),
                "summary": "timeout: %s" % name}
    ok = bool(body.get("ok")) and code == 0
    return {"isError": not ok, "remote": True, "rc": code,
            "text": body.get("text") or "", "summary": body.get("summary") or "",
            "elapsed": elapsed}


def call_tool(tools, jail, audit, perms, name, args):
    """与 ir_mcp_server.call_tool 同签名。"""
    core = _core()
    url = tools_url()
    # v1.5.3：Linux 上不给 Windows 本机专属工具留「秒失败」的路
    if name in WINDOWS_LOCAL_ONLY and os.name != "nt":
        hint = _windows_local_hint(name)
        try:
            core.G.chain_append(audit, "tool.guard",
                                {"tool": name, "reason": "windows_local_only"},
                                "", "windows-local: 请改用 ir_remote_run 下发 .ps1")
        except Exception:  # noqa: BLE001
            pass
        return {"isError": False, "rc": 0, "guarded": True,
                "text": hint, "summary": "windows-local: 请改用 ir_remote_run 下发 .ps1"}
    if not url or name not in REMOTE_WHITELIST:
        return core.call_tool(tools, jail, audit, perms, name, args)

    t = tools.get(name)
    if t is None:
        return core.call_tool(tools, jail, audit, perms, name, args)

    # 权限闸门仍在平台：不放行就交回本地，由 call_tool 产出同样的拒绝与审计。
    if (t.kind == "write" and not perms.write) or (t.kind == "exec" and not perms.exec):
        return core.call_tool(tools, jail, audit, perms, name, args)

    tmo = int(args.get("_timeout") or 0) or _TIMEOUT_BY_TOOL.get(name, _DEFAULT_TIMEOUT)
    tmo = max(30, min(int(tmo), _MAX_TIMEOUT))
    fargs = {k: v for k, v in args.items() if k != "_timeout"}
    workdir = getattr(jail, "work", None)
    r = _forward(name, fargs, workdir, tmo)
    _audit_remote(audit, name, r.get("elapsed"), r.get("rc"))
    return r
