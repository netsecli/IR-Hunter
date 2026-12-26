#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IR-Hunter 工具服务（跑在独立工具容器内）。

设计约束：
  * 单源：复用 mcp_proto/ir_mcp_server.py 的 build_tools() / call_tool()，
    本文件不复制任何工具实现，也不修改 ir_mcp_server.py。
  * 纯 stdlib（http.server），不引第三方。
  * 平台容器不再在自己进程里跑采集脚本；采集/执行类工具一律转发到这里。

协议：
  GET  /healthz -> {"ok":true,"version":..,"pkg":..,"uid":..,"tools":N}
  GET  /tools   -> [{"name":..,"kind":..,"remote":true|false}]
  POST /exec    body {"name":..,"args":..,"workdir":..,"timeout":..}
                -> {"ok":bool,"code":int,"text":str,"summary":str,"elapsed":float}

鉴权：Authorization: Bearer $IR_TOOL_TOKEN；缺失/不符 -> 401，且绝不执行。
白名单外 -> 403。服务端强制超时（默认 300s，上限 1800s）-> ok:false, code:124。
"""
import hmac
import json
import os
import sys
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------- 配置
VERSION = os.environ.get("IR_TOOL_VERSION", "1.4.7")
TOKEN = os.environ.get("IR_TOOL_TOKEN", "")
PORT = int(os.environ.get("IR_TOOL_PORT", "8100") or 8100)
PKG = os.environ.get("IR_PKG_ROOT", "/opt/ir-kit-work")
CASES = os.path.realpath(os.environ.get("IR_TOOL_CASES", "/cases"))
DEFAULT_TIMEOUT = 300
MAX_TIMEOUT = 1800
AUDIT_PATH = os.path.join(tempfile.gettempdir(), "tool-audit.json")

# 第一阶段执行面白名单（采集 / 执行类）。以 build_tools() 实际名字为准，
# 启动时做一次交集，缺的记日志、多的忽略。
WHITELIST_REQ = {
    "ir_triage_lin", "ir_collect_win", "ir_linir_triage",
    "ir_persist_collect", "ir_evtlog_collect", "ir_mft_scan",
    "ir_pcap_success_judge", "ir_wef_check", "ir_remote_run",
    "ir_flag_scan", "ir_kysec_log", "ir_av_surface_check",
}

import ir_mcp_server as core  # noqa: E402  (PYTHONPATH=/opt/toolsvc)

TOOLS = {}
REMOTE = set()


def _init_tools():
    """建工具表并求白名单交集。失败不退出，健康检查里带错误。"""
    global TOOLS, REMOTE
    base_jail = core.Jail(PKG, CASES)
    TOOLS = core.build_tools(base_jail, PKG, sys.executable)
    REMOTE = {n for n in WHITELIST_REQ if n in TOOLS}
    missing = sorted(WHITELIST_REQ - set(TOOLS))
    if missing:
        print("WARN 白名单里以下工具不存在，已忽略：%s" % ", ".join(missing), flush=True)
    print("READY tools=%d remote=%d pkg=%s uid=%d"
          % (len(TOOLS), len(REMOTE), PKG, os.getuid()), flush=True)


def _jail_for(workdir):
    """每次请求一个路径牢；workdir 必须落在 IR_TOOL_CASES 之下。"""
    root = os.path.realpath(workdir or CASES)
    if not (root == CASES or root.startswith(CASES + os.sep)):
        raise PermissionError("workdir 越界：%s（必须位于 %s 之下）" % (root, CASES))
    return core.Jail(PKG, root)


OWNER_UID = int(os.environ.get("IR_TOOL_OWNER_UID", "1000") or 1000)
OWNER_GID = int(os.environ.get("IR_TOOL_OWNER_GID", "1000") or 1000)


def _chown_tree(root):
    """工具以 root 运行，产物默认 root:root/0700，平台（uid 1000）读不到。
    每次采集后把 CASES 下的产物改归平台 uid —— 否则「采到了但平台打不开」。"""
    if os.geteuid() != 0:
        return
    base = os.path.realpath(CASES)
    r = os.path.realpath(root or base)
    if not (r == base or r.startswith(base + os.sep)):
        return
    for dirpath, dirnames, filenames in os.walk(r):
        for n in list(filenames) + list(dirnames):
            try:
                os.chown(os.path.join(dirpath, n), OWNER_UID, OWNER_GID)
            except OSError:
                pass


def _exec(name, args, workdir, timeout):
    """执行一个工具；超时靠工作线程 + join，超时返回 124。"""
    t0 = time.time()
    result = {}

    def run():
        try:
            jail = _jail_for(workdir)
            # ★ 必须按请求的 workdir 建表：build_tools 把 jail.inner 绑在闭包里，
            #   复用基准 jail 会让相对路径 out 落到 /cases 根，而不是案件目录。
            tools = core.build_tools(jail, PKG, sys.executable)
            result["r"] = core.call_tool(tools, jail, AUDIT_PATH,
                                         core.Perms(True, True), name, args)
        except Exception as e:  # noqa: BLE001
            result["err"] = "%s: %s" % (type(e).__name__, e)
            traceback.print_exc()

    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(timeout)
    try:
        _chown_tree(workdir or CASES)
    except Exception:                                       # noqa: BLE001
        traceback.print_exc()
    elapsed = round(time.time() - t0, 3)
    if th.is_alive():
        print("exec %s %.3fs code=124 timeout" % (name, elapsed), flush=True)
        return {"ok": False, "code": 124, "elapsed": elapsed,
                "text": "工具执行超时（%ss）：%s" % (timeout, name), "summary": "timeout"}
    if "err" in result:
        print("exec %s %.3fs code=1 error" % (name, elapsed), flush=True)
        return {"ok": False, "code": 1, "elapsed": elapsed,
                "text": "工具执行异常：%s" % result["err"], "summary": result["err"][:80]}
    r = result.get("r") or {}
    code = int(r.get("rc", 0 if not r.get("isError") else 1) or 0)
    text = r.get("text") or ""
    print("exec %s %.3fs code=%d" % (name, elapsed, code), flush=True)
    return {"ok": code == 0, "code": code, "elapsed": elapsed,
            "text": text, "summary": (text.strip().splitlines() or [""])[0][:200]}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "irhunter-tool/" + VERSION

    def log_message(self, fmt, *a):  # 静默默认 access log，只留 exec 行
        pass

    # ------------------------------------------------------------ helpers
    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        got = self.headers.get("Authorization") or ""
        want = "Bearer " + TOKEN if TOKEN else None
        if not want or not got or not hmac.compare_digest(got, want):
            self._send(401, {"ok": False, "error": "unauthorized"})
            return False
        return True

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    # ------------------------------------------------------------ routes
    def do_GET(self):
        if self.path.split("?")[0] == "/healthz":
            self._send(200, {"ok": True, "version": VERSION, "pkg": PKG,
                             "uid": os.getuid(), "tools": len(TOOLS),
                             "remote": len(REMOTE), "cases": CASES})
            return
        if self.path.split("?")[0] == "/tools":
            if not self._authed():
                return
            self._send(200, [{"name": n, "kind": t.kind, "remote": n in REMOTE}
                             for n, t in sorted(TOOLS.items())])
            return
        self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/exec":
            self._send(404, {"ok": False, "error": "not found"})
            return
        if not self._authed():
            return  # 401 已发，绝不执行
        try:
            body = self._body()
        except Exception as e:  # noqa: BLE001
            self._send(400, {"ok": False, "error": "bad json: %s" % e})
            return
        name = str(body.get("name") or "")
        if name not in REMOTE:
            self._send(403, {"ok": False, "error": "工具不在执行面白名单：%s" % name,
                             "whitelist": sorted(REMOTE)})
            return
        args = body.get("args") or {}
        if not isinstance(args, dict):
            self._send(400, {"ok": False, "error": "args 必须是对象"})
            return
        # 平台是权限闸门；到这里意味着已放行，工具容器内开闸。
        if TOOLS[name].kind in ("write", "exec"):
            args = dict(args)
            args["approve"] = True
        try:
            tmo = int(body.get("timeout") or DEFAULT_TIMEOUT)
        except (TypeError, ValueError):
            tmo = DEFAULT_TIMEOUT
        tmo = max(1, min(tmo, MAX_TIMEOUT))
        # ★ v1.4.17：目标机口令按请求注入（只允许 IR_TARGET_PW），执行完立即还原
        _env = body.get("env") or {}
        _prev = {}
        if isinstance(_env, dict) and _env.get("IR_TARGET_PW"):
            _prev["IR_TARGET_PW"] = os.environ.get("IR_TARGET_PW")
            os.environ["IR_TARGET_PW"] = str(_env["IR_TARGET_PW"])[:256]
        try:
            result = _exec(name, args, body.get("workdir"), tmo)
            self._send(200, result)
        except Exception as e:                                  # noqa: BLE001
            traceback.print_exc()
            self._send(500, {"ok": False, "code": 1, "text": "内部错误：%s" % e,
                             "summary": "internal error", "elapsed": 0.0})
        finally:
            for _k, _v in _prev.items():
                if _v is None:
                    os.environ.pop(_k, None)
                else:
                    os.environ[_k] = _v


def main():
    _init_tools()
    if not TOKEN:
        print("FATAL 未设置 IR_TOOL_TOKEN，拒绝启动", flush=True)
        sys.exit(3)
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    srv.daemon_threads = True
    print("LISTEN 0.0.0.0:%d version=%s" % (PORT, VERSION), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
