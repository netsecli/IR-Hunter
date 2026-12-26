# -*- coding: utf-8 -*-
"""alert_inbox.py — 告警文件落地适配器（非 webhook 来源，v1.4.0 阶段 4）。

场景：有些 SOAR/采集端不方便发 HTTP，只往共享目录丢 JSON 文件。本适配器
轮询 IR_HUNTER_ALERT_INBOX 指定目录，把每个 *.json 当作一条告警体，复用
Handler._handle_alert_ingest 的完整核心（必填校验 / (source,alert_id) 幂等 /
asset+rule 24h 归并 / 建案留证 / outbox 回写入队）。

处理结果：
  - 成功（201 新建 或 200 重复/归并）→ 文件移入 <dir>/done/
  - 失败（400/404/500 等确定性失败）→ 文件移入 <dir>/failed/ 并写同名 .error

不引入依赖、不改动 HTTP 路径；目录权限即授权边界（部署时限制可写者）。

纯标准库，与主程序同进程（后台 daemon 线程）。
"""
from __future__ import annotations

import json
import os
import shutil
import threading
import time

DONE_DIR = "done"
FAILED_DIR = "failed"
INBOX_ACTOR = "file-inbox"


class _InboxShim:
    """把 Handler._handle_alert_ingest 当纯函数调用的最小垫片。

    只实现该核心实际触碰的成员：_v1_perm / _v1_err / _json_v1 /
    _client_ip / root / path。_json_v1 与 _v1_err 不写 HTTP 响应，
    而是把 (http_code, payload) 返回给调用方。
    """

    def __init__(self, root: str):
        self.root = root
        self.path = "/file-inbox"

    def _v1_perm(self, perm: str) -> bool:      # noqa: ARG002
        # 本地目录来源：授权边界是目录写权限，由部署层控制
        return True

    def _v1_err(self, code: int, err: str, msg: str, extra: dict | None = None):
        d = {"ok": False, "code": err, "error": msg}
        if isinstance(extra, dict):
            d.update(extra)
        return (code, d)

    def _json_v1(self, data, code: int = 200, meta_extra: dict | None = None):
        d = {"ok": True, "data": data}
        if isinstance(meta_extra, dict):
            d["meta"] = meta_extra
        return (code, d)

    def _client_ip(self) -> str:
        return "file-inbox"


def _move(src: str, dest_dir: str) -> str:
    os.makedirs(dest_dir, exist_ok=True)
    base = os.path.basename(src)
    dest = os.path.join(dest_dir, base)
    # 同名冲突时加时间戳后缀，绝不覆盖历史处理结果
    if os.path.exists(dest):
        stem, ext = os.path.splitext(base)
        dest = os.path.join(dest_dir, "%s.%d%s" % (stem, int(time.time()), ext))
    shutil.move(src, dest)
    return dest


def process_file(handler_cls, shim: _InboxShim, fp: str) -> tuple[bool, dict, int | None]:
    """处理单个告警文件。返回 (成功, 结果字典, http 码)。"""
    try:
        with open(fp, encoding="utf-8") as f:
            body = json.load(f)
    except OSError as e:
        return False, {"error": "读取失败：%s" % e}, None
    except ValueError as e:
        return False, {"error": "JSON 解析失败：%s" % e}, None
    if not isinstance(body, dict):
        return False, {"error": "告警体必须是 JSON 对象"}, None

    rec = {"label": INBOX_ACTOR, "role": "ingest", "id": 0}
    code, payload = handler_cls._handle_alert_ingest(shim, body, rec)  # noqa: SLF001
    ok = code in (200, 201)
    return ok, payload if isinstance(payload, dict) else {}, code


def drain_once(handler_cls, shim: _InboxShim, inbox_dir: str) -> dict:
    """扫一遍目录并按结果归档；返回计数（供测试直接调用）。"""
    names = sorted(n for n in os.listdir(inbox_dir)
                   if n.lower().endswith(".json") and os.path.isfile(
                       os.path.join(inbox_dir, n)))
    stat = {"seen": len(names), "ok": 0, "failed": 0, "cases": []}
    for name in names:
        fp = os.path.join(inbox_dir, name)
        ok, payload, code = process_file(handler_cls, shim, fp)
        if ok:
            _move(fp, os.path.join(inbox_dir, DONE_DIR))
            stat["ok"] += 1
            data = payload.get("data") or {}
            stat["cases"].append({"file": name, "case_id": data.get("case_id"),
                                  "merged_into": data.get("merged_into"),
                                  "code": code})
        else:
            dest = _move(fp, os.path.join(inbox_dir, FAILED_DIR))
            try:
                with open(dest + ".error", "w", encoding="utf-8") as f:
                    json.dump({"code": code, "payload": payload}, f,
                              ensure_ascii=False, indent=2)
            except OSError:
                pass
            stat["failed"] += 1
    return stat


def start_worker(root: str, inbox_dir: str, stop_flag: dict | None = None,
                 interval: float = 3.0) -> threading.Thread:
    """启动目录轮询线程（daemon）。stop_flag 由 main 传入以支持优雅关停。"""
    os.makedirs(inbox_dir, exist_ok=True)
    for sub in (DONE_DIR, FAILED_DIR):
        os.makedirs(os.path.join(inbox_dir, sub), exist_ok=True)
    if stop_flag is None:
        stop_flag = {"flag": False}
    shim = _InboxShim(root)

    def _loop():
        # 延迟导入：ir_ui 是主程序，运行时已加载，避免循环导入
        import ir_ui
        handler_cls = ir_ui.Handler
        while not stop_flag.get("flag", False):
            try:
                stat = drain_once(handler_cls, shim, inbox_dir)
                if stat["seen"]:
                    print("告警文件适配器：处理 %d 个（成功 %d / 失败 %d）"
                          % (stat["seen"], stat["ok"], stat["failed"]))
            except Exception as e:                      # noqa: BLE001
                print("告警文件适配器：本轮异常 %s: %s" % (type(e).__name__, e))
            waited = 0.0
            while waited < interval and not stop_flag.get("flag", False):
                time.sleep(0.2)
                waited += 0.2

    t = threading.Thread(target=_loop, name="alert-file-inbox", daemon=True)
    t.start()
    return t
