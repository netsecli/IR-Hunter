#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
ir_ui.py — 本地 WebUI（127.0.0.1 · 纯标准库 · 零依赖）

为什么是本地 WebUI 而不是原生 GUI
--------------------------------
  ① 零依赖：只用 http.server，不需要 node / 打包器 / 前端构建
  ② 跨平台：Windows / Linux 同一份代码
  ③ 证据可视化天然受益：链、覆盖账本、SVG 攻击链图都能直接渲染
  ④ 只监听回环，不开端口给外网；路径牢限制到案例根内

接口
----
  GET  /                  → ui.html
  GET  /api/cases         → 案例列表（含任务摘要与结果）
  GET  /api/case?id=X     → 单个案例：run.json + audit 链 + last_submit + 产物清单
  GET  /file?id=X&name=Y  → 产物下载（限制在案例目录内，禁路径穿越）
  GET  /api/progress      → 当前运行的实时进度（轮次/工具调用/最近动作）
  POST /api/run           → **发起一轮应急响应**（body: task / allow_write / allow_exec /
                            redact / max_turns / case_id）

★ 为什么必须有 POST /api/run
  2026-12-07 实机反馈：用户双击程序打开看板后**没有任何入口**，只能看历史案例 ——
  一个只能看的界面等于没有产品。看板必须是「能发起排查」的工作台，不是只读报表。

用法
----
  python ir_ui.py --cases-root ./_cases [--port 8765] [--open]
"""
from __future__ import annotations

import argparse
import datetime
import html
import json
import os
import re
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import auth_layer
import task_store
import api_keys
import alert_store
import i18n_msg
import ir_approvals

HERE = os.path.dirname(os.path.abspath(__file__))
UI_FILE = os.path.join(HERE, "ui.html")
# v1.5.3：报告.退回.md（交付检验退回的正文）此前不在白名单里 ⇒ 报告列表永远看不到
# 「未通过检验」，产物页签也看不到退回稿（前端 v1.4.9 已写好该标签，但文件压根没下发）。
CASE_FILES = ("报告.md", "报告.退回.md", "报告.草稿.md", "报告.docx", "报告.svg", "attack_path.svg",
              "audit.json", "run.json", "last_submit.json")

# 产品标识与版本（版本号动态化：权威源 release/VERSION，读不到则回退内置常量）
PRODUCT_NAME = "猎影·应急响应工具箱"
DEFAULT_VERSION = "1.1.2"

# SOAR 告警接入（入站）：请求体上限 2MB（设计 §2.3）
ALERT_MAX_BODY = 2 * 1024 * 1024
# 告警必填字段（校验时按此给 400 + 指明字段）
ALERT_REQUIRED = ("alert_id", "source", "title")
# severity 合法值
ALERT_SEVERITIES = ("critical", "high", "medium", "low", "info")
# 严重度序（切片 3）：新告警高于主案件 → 强制开新案，避免升级信号被埋掉
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def current_version_info() -> tuple[str, str]:
    """当前版本号 + 来源。返回 (version, source)。

    source 取值：env（IR_HUNTER_VERSION 环境变量，容器可覆盖）
               / file（读到 release/VERSION）
               / default（回退内置常量）。
    候选路径覆盖多态：
      环境变量 IR_HUNTER_VERSION
      开发态 产品根/release/VERSION（产品根 = app/ 的上一级）
      app/ 内 release/VERSION
      打包态 <app_root>/release/VERSION（若随包带了 VERSION 则命中）
      容器形态 <app_root>/../release/VERSION（B3：release 在 app 上级）
    都读不到 → 回退 DEFAULT_VERSION。
    """
    # 1) 环境变量优先（容器形态可注入）
    env_v = os.environ.get("IR_HUNTER_VERSION", "").strip()
    if env_v:
        return _norm_version(env_v), "env"
    here = os.path.dirname(os.path.abspath(__file__))
    cands = [
        os.path.join(os.path.dirname(here), "release", "VERSION"),   # 开发态 产品根/release/VERSION
        os.path.join(here, "release", "VERSION"),                     # app/release/VERSION
    ]
    try:
        from paths import app_root  # 打包态资源根（_MEIPASS）
        cands.append(os.path.join(app_root(), "release", "VERSION"))  # 打包态
        cands.append(os.path.join(app_root(), "..", "release", "VERSION"))  # 容器形态
    except Exception:
        pass
    for c in cands:
        try:
            with open(c, "r", encoding="utf-8") as f:
                v = f.read().strip()
            if v:
                return _norm_version(v), "file"
        except OSError:
            continue
    return _norm_version(DEFAULT_VERSION), "default"


def _norm_version(v: str) -> str:
    """版本号形态规范化（唯一收口）：去掉误写的前导 v/V 与空白。

    版本号权威源只有一个（release/VERSION 或包内 VERSION），本函数不做任何
    版本推断，只容忍「文件里写成 v1.2.0」这类笔误，避免页面出现 vv1.2.0。
    """
    v = (v or "").strip()
    if v[:1] in ("v", "V"):
        v = v[1:].strip()
    return v


def current_version() -> str:
    """当前版本号（权威源 release/VERSION，每请求读盘以便改文件即生效）。"""
    return current_version_info()[0]

# 开发态：配置层 / 工具层 / 门禁在兄弟目录（打包态是平铺同目录，这些路径不存在则跳过）。
# ★ 实测：漏了这段，看板点「开始」直接报 ModuleNotFoundError: model_config —— 界面能开、功能全废。
for _sub in ("mcp_proto", "gate_proto", "modelcfg_proto"):
    _p = os.path.join(os.path.dirname(HERE), _sub)
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

# 当前运行状态（同一时刻只允许一轮：模型调用有成本，且同一案件目录并发写会互相覆盖）
RUN: dict = {"on": False, "case": "", "task": "", "err": "", "started": "",
             "finished": "", "ok": None, "reason": "",
             # ★ 2026-12-13 运行态可视化：让用户看得到阶段/轮次/当前动作
             "turn": 0, "max_turns": 0, "tool_calls": 0, "last_tool": "",
             "last_summary": "", "stage": -1, "injects": 0, "heartbeat": ""}
RLOCK = threading.Lock()
AGENT_REF: dict = {"ref": None}          # 运行中的 Agent（供中途注入用）


def set_run(**kw) -> None:
    with RLOCK:
        RUN.update(kw)


RUN_QUEUE: list[dict] = []      # ★ v1.4.18 待跑任务（FIFO，进程内；重启即清）
QUEUE_POS: dict[str, int] = {}  # 案件 → 排队位次（1 起）


def get_run() -> dict:
    with RLOCK:
        return dict(RUN)


def _run_status(**kw) -> None:
    """Agent 每轮回报运行态（仅内存，不落盘）。"""
    with RLOCK:
        for k, v in kw.items():
            RUN[k] = v
        RUN["heartbeat"] = time.strftime("%H:%M:%S")


def cfg_dir() -> str:
    """配置目录：优先 IR_HUNTER_CONFIG_DIR；容器内 /data 持久卷则用 /data/model；
    再否则回退默认（%APPDATA%\\IR-Hunter 或 ~/IR-Hunter）。"""
    import model_config as mc
    env = os.environ.get("IR_HUNTER_CONFIG_DIR")
    if env:
        return env
    # ★ 容器内 /data 为持久卷：配置落 /data/model，避免容器重建丢失（镜像层 /app 不可持久）
    data_dir = "/data"
    if os.path.isdir(data_dir) and os.access(data_dir, os.W_OK):
        cand = os.path.join(data_dir, "model")
        try:
            os.makedirs(cand, exist_ok=True)
            if os.access(cand, os.W_OK):
                return cand
        except OSError:
            pass
    return mc.cfg_dir(None)


def config_view() -> dict:
    """给前端的配置视图。★ 永远不回传密钥真值，只回掩码。"""
    import model_config as mc
    d = cfg_dir()
    cfg = mc.load_cfg(d)
    key = ""
    try:
        key = mc.load_key(d)
    except Exception:                                       # noqa: BLE001 解密失败不该让页面崩
        cfg = dict(cfg, key_store="(解密失败)")
    _cr = getattr(Handler, "root", None) or os.path.abspath(os.path.join(HERE, "_cases"))
    _dbp = getattr(task_store.STORE, "db_path", None) or os.path.abspath(os.path.join(HERE, "_data", "irhunter.db"))
    return {"configured": bool(cfg), "dir": d, "cfg_path": mc.cfg_path(d),
            "key_path": mc.key_path(d), "providers": sorted(mc.PROVIDERS),
            "provider": cfg.get("provider", ""), "base_url": cfg.get("base_url", ""),
            "model": cfg.get("model", ""), "temperature": cfg.get("temperature", 0.2),
            "max_tokens": cfg.get("max_tokens", 4096), "timeout_s": cfg.get("timeout_s", 120),
            "capabilities": cfg.get("capabilities", {}), "fingerprint": cfg.get("fingerprint", ""),
            "key_store": cfg.get("key_store", ""), "key_masked": mc.mask(key),
            "platform": "linux" if not mc.IS_WIN else "windows",
            "cases_root": _cr, "db_path": _dbp,
            "updated_at": cfg.get("updated_at", "")}


def _num(v, lo: float, hi: float, dflt: float) -> float:
    try:
        x = float(v)
    except (TypeError, ValueError):
        return dflt
    return max(lo, min(hi, x))


def save_config(body: dict) -> tuple[bool, str, dict]:
    """写配置。返回 (ok, 错误信息, 视图)。★ 密钥只在内存里活一次，不进日志、不进响应。"""
    import model_config as mc
    prov = str(body.get("provider") or "custom").strip()
    if prov not in mc.PROVIDERS:
        return False, "未知 provider：%s（可选 %s）" % (prov, " / ".join(sorted(mc.PROVIDERS))), {}
    preset = mc.PROVIDERS[prov]
    base = (str(body.get("base_url") or "").strip() or preset["base_url"]).rstrip("/")
    if not base:
        return False, "provider=%s 必须填 Base URL（一般以 /v1 结尾）" % prov, {}
    if not (base.startswith("http://") or base.startswith("https://")):
        return False, "Base URL 必须以 http:// 或 https:// 开头", {}
    model = str(body.get("model") or "").strip()
    if not model:
        return False, "必须填模型名（model）", {}

    d = cfg_dir()
    old = mc.load_cfg(d)
    key = str(body.get("api_key") or "").strip()
    if not key and preset["key_required"]:
        try:
            have = bool(mc.load_key(d))
        except Exception:                                   # noqa: BLE001
            have = False
        if not have:
            return False, "provider=%s 需要 API Key（现在还没有密钥，请一并填上）" % prov, {}

    cfg = dict(old)
    cfg.update({"version": 1, "provider": prov, "base_url": base, "model": model,
                "temperature": _num(body.get("temperature"), 0.0, 2.0, 0.2),
                "max_tokens": int(_num(body.get("max_tokens"), 256, 32768, 4096)),
                "timeout_s": int(_num(body.get("timeout_s"), 10, 600, 120)),
                "key_ref": mc.key_filename() if preset["key_required"] else "(可选)",
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S")})
    # ★ 换了端点或模型 ⇒ 旧能力指纹作废，别让它继续冒充「已自检」
    if (old.get("base_url"), old.get("model")) != (base, model):
        cfg.pop("capabilities", None)
        cfg.pop("fingerprint", None)
    if key:
        cfg["key_store"] = mc.save_key(d, key)
    elif "key_store" not in cfg:
        cfg["key_store"] = "(未设置)"
    mc.save_cfg(d, cfg)
    return True, "", config_view()


def case_exists(root: str, cid: str) -> bool:
    """案件目录是否已存在（含空目录）。用于防止新建案件覆盖旧产物。"""
    return bool(safe_case(root, cid))


# ── P1 案例状态流（状态机）──────────────────────────────────────────────
# 借鉴 iris-web 案例追踪器的设计思想（只借鉴，代码自研）。生命周期：
#   草稿 → 调查 → 挂证 → 报告 → 已结案
# 状态持久化在案例目录的 case_state.json；不写入 run.json（那是 agent 运行记录，别混）。
CASE_STATES = ("草稿", "调查", "挂证", "报告", "已结案")
STATE_TRANSITIONS = {
    "草稿": ("调查",),
    "调查": ("挂证", "草稿"),
    "挂证": ("报告", "调查"),
    "报告": ("已结案", "挂证"),
    "已结案": ("已结案",),          # 终态，只允许幂等重申
}


def state_path(d: str) -> str:
    return os.path.join(d, "case_state.json")


def load_state(d: str) -> dict:
    """读案例状态；无 case_state.json 时按现有产物推断初始状态。

    已有报告/审计链的老案例推断为「报告」，全新案例为「草稿」，
    避免 P1 上线后老案例状态凭空丢失。
    """
    st = read_json(state_path(d))
    if st and st.get("state") in CASE_STATES:
        return st
    has_report = os.path.exists(os.path.join(d, "报告.md"))
    audit = read_json(os.path.join(d, "audit.json")).get("records") or []
    init = "报告" if (has_report and audit) else "草稿"
    return {"state": init, "history": []}


def save_state(d: str, st: dict) -> None:
    with open(state_path(d), "w", encoding="utf-8", newline="\n") as f:
        json.dump(st, f, ensure_ascii=False, indent=2)


def evidence_attached(d: str) -> bool:
    """是否已挂证：审计链至少一条真实记录（呼应 G3 交付物可复核）。

    结案门槛：没有证据链就结案，等于凭空结案，故「已结案」强制要求已挂证。
    """
    recs = read_json(os.path.join(d, "audit.json")).get("records") or []
    return len(recs) >= 1


def transition_state(d: str, target: str) -> tuple[bool, str, dict]:
    """流转案例状态，带合法性校验。返回 (ok, error, 新状态视图)。"""
    if target not in CASE_STATES:
        return False, "未知状态「%s」，合法值：%s" % (target, "/".join(CASE_STATES)), {}
    st = load_state(d)
    cur = st.get("state", "草稿")
    if target not in STATE_TRANSITIONS.get(cur, ()):
        return False, ("非法流转：%s → %s。合法流转：%s"
                       % (cur, target, "/".join(STATE_TRANSITIONS.get(cur, ()) or ("(无)",)))), {}
    # 结案门槛：必须已挂证（有证据链）
    if target == "已结案" and not evidence_attached(d):
        return False, "结案前必须已挂证：案例还没有证据链（audit.json 无记录），先完成取证再结案", {}
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    if cur != target:
        st.setdefault("history", []).append({"from": cur, "to": target, "at": now})
        st["state"] = target
        st["updated_at"] = now
        save_state(d, st)
    return True, "", {"state": st["state"], "history": st.get("history", []),
                      "updated_at": st.get("updated_at", now), "evidence_attached": evidence_attached(d)}


# ── P1 模块化案例：证据 / IOC / 评论分离 ─────────────────────────────────
# 借鉴 iris-web cases/evidences/iocs/comments 分层思想（只借鉴，代码自研）。
# 各自独立存储在案例 out/ 目录（与现有产物同目录），报告引用逐条带 id 可回溯。
#   证据 = 取证得到的原始材料条目；IOC = 失陷指标；评论 = 分析员批注。
MOD_FILES = {"evidences": "evidences.json", "iocs": "iocs.json", "comments": "comments.json"}
IOC_TYPES = ("ip", "domain", "url", "hash", "filepath", "registry", "account", "other")


def mod_path(d: str, kind: str) -> str:
    return os.path.join(d, "out", MOD_FILES[kind])


def _load_mod(d: str, kind: str) -> list:
    data = read_json(mod_path(d, kind))
    items = data.get("items") if isinstance(data, dict) else None
    return items if isinstance(items, list) else []   # 文件不存在/无 items 时兜底空列表


def _save_mod(d: str, kind: str, items: list) -> None:
    p = mod_path(d, kind)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"items": items}, f, ensure_ascii=False, indent=2)


def _next_id(items: list, prefix: str) -> str:
    return "%s-%04d" % (prefix, len(items) + 1)


def list_mod(d: str, kind: str) -> list:
    return _load_mod(d, kind)


def add_mod(d: str, kind: str, body: dict) -> tuple[bool, str, dict]:
    """追加一条证据/IOC/评论。字段随 kind 而异，公共字段 id/at。"""
    items = _load_mod(d, kind)
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    item = {"id": _next_id(items, {"evidences": "EV", "iocs": "IOC", "comments": "CM"}[kind]),
            "at": now}
    if kind == "evidences":
        desc = str(body.get("desc") or "").strip()
        if not desc:
            return False, "证据必须有描述（desc）", {}
        item.update({"desc": desc,
                     "source": str(body.get("source") or "").strip(),
                     "ref": str(body.get("ref") or "").strip()})   # ref=报告/审计引用（可回溯）
    elif kind == "iocs":
        val = str(body.get("value") or "").strip()
        itype = str(body.get("type") or "other").strip()
        if not val:
            return False, "IOC 必须有值（value）", {}
        if itype not in IOC_TYPES:
            return False, "未知 IOC 类型「%s」，合法值：%s" % (itype, "/".join(IOC_TYPES)), {}
        item.update({"value": val, "type": itype,
                     "note": str(body.get("note") or "").strip()})
    else:  # comments
        text = str(body.get("text") or "").strip()
        if not text:
            return False, "评论不能为空（text）", {}
        item.update({"text": text, "author": str(body.get("author") or "分析员").strip()})
    items.append(item)
    _save_mod(d, kind, items)
    return True, "", item


def _mentioned(text: str, name: str) -> bool:
    """v1.5.45：@提及精确匹配——@name 前后不能是用户名字符（字母数字 . _ -）。

    @alice 不命中 @alicex；「请@alice看一下」/「@alice，」/ 行尾 都算。
    """
    if not name:
        return False
    pat = r"(?<![A-Za-z0-9_.\-])@" + re.escape(name) + r"(?![A-Za-z0-9_.\-])"
    return re.search(pat, text or "") is not None


def _mentions_read_path() -> str:
    return os.path.join(auth_layer.AUTH.auth_dir, "mentions_read.json")


def _mentions_read_ts(user: str) -> str:
    try:
        with open(_mentions_read_path(), "r", encoding="utf-8") as f:
            return str((json.load(f) or {}).get(user) or "")
    except (OSError, ValueError):
        return ""


def _mentions_mark_read(user: str, ts: str) -> str:
    """把该用户的 @提及 已读水位推进到 ts（只增不减）。返回最终水位。"""
    cur = _mentions_read_ts(user)
    if ts <= cur:
        return cur
    try:
        p = _mentions_read_path()
        try:
            with open(p, "r", encoding="utf-8") as f:
                d = json.load(f) or {}
        except (OSError, ValueError):
            d = {}
        d[user] = ts
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            json.dump(d, f, ensure_ascii=False, indent=2)
        os.replace(tmp, p)
    except OSError:
        pass
    return ts


def run_probe(deep: bool) -> tuple[bool, dict]:
    """能力自检 P1~P3（deep 再加 P4）。★ 会真的调用模型，页面必须先告知。"""
    import model_config as mc
    d = cfg_dir()
    cfg = mc.load_cfg(d)
    if not cfg:
        return False, {"error": "还没配置模型 —— 先在「模型配置」里保存"}
    try:
        key = mc.load_key(d)
        items = mc.probe_items(cfg, key, deep)
    except Exception as e:                                  # noqa: BLE001 端点异常要变成红字，不是 500
        return False, {"error": "自检失败：%s: %s" % (type(e).__name__, e)}
    fp = mc.fingerprint(items)
    cfg["capabilities"] = {n.split(" ")[0]: ("1" if ok else "0") for n, ok, _ in items}
    cfg["fingerprint"] = fp
    mc.save_cfg(d, cfg)
    # v1.5.15: 判定口径改为「P1 连通 + P3 工具调用」通过即视为可排查；P2/P4 只算短板提示（实测 kimi-k3 P2 FAIL 但案件跑通）
    hard = [n for n, ok, note in items
            if not ok and n.startswith(("P1", "P3")) and "未测" not in note]
    no_tool = any(n.startswith("P3") and not ok for n, ok, _ in items)
    return (not hard and not no_tool), {
        "items": [{"name": n, "ok": ok, "note": note} for n, ok, note in items],
        "fingerprint": fp, "hard_fail": hard, "no_tool": no_tool}


def read_json(p: str) -> dict:
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def safe_case(root: str, cid: str) -> str | None:
    """案例名必须是单层目录名，且解析后仍在根内 —— 禁 ../ 与绝对路径。"""
    if not cid or "/" in cid or "\\" in cid or cid in (".", ".."):
        return None
    real = os.path.realpath(os.path.join(root, cid))
    root_real = os.path.realpath(root)
    if not (real == root_real or real.startswith(root_real + os.sep)):
        return None
    return real if os.path.isdir(real) else None


def _alert_merge_fp(obj, keys) -> str:
    """归并指纹：取 obj 里 keys 顺序第一个非空值；全空则用 JSON 序列化。"""
    if isinstance(obj, dict):
        for k in keys:
            v = obj.get(k)
            if v is not None and str(v).strip():
                return str(v).strip().lower()
    if obj is None:
        return ""
    try:
        return json.dumps(obj, ensure_ascii=False, sort_keys=True).lower()
    except (TypeError, ValueError):
        return ""


def _alert_case_id(source: str, alert_id: str) -> str:
    """告警建案 case_id：case-alert-<source>-<alert_id>（清洗后）。

    非法字符（非 [A-Za-z0-9_-]）替换为 '-'，合并连续 '-'，去首尾 '-',
    空段回退 'unknown'；总长 ≤ 64（超出截断）。**不允许出现 '.'**——
    否则 '.' 能组合成 '..'，os.path.realpath 会解析为父目录造成路径逃逸。
    保证结果满足 safe_case 约束（单层目录名、不含 / \\ 与 ..）。
    """
    import re as _re
    parts = []
    for seg in (source, alert_id):
        s = _re.sub(r"[^A-Za-z0-9_-]+", "-", str(seg or ""))
        s = _re.sub(r"-{2,}", "-", s).strip("-")
        parts.append(s or "unknown")
    cid = "case-alert-%s-%s" % (parts[0], parts[1])
    return cid[:64]


# DEFECT-00X：/file 与 /api/preview 允许的白名单单层子目录（报告产物落 out/）
_CASE_SUBDIR_WHITELIST = ("out",)


def _resolve_case_file(cdir: str, name: str) -> str | None:
    """解析案件内文件路径（路径牢 + 白名单子目录），供 /file 与 /api/preview 共用。

    只允许两种形态（name 统一按 ``/`` 分隔处理，``\\`` 会先归一化为 ``/``）：
      1) 根级单文件名（无斜杠），如 报告.md / audit.json；
      2) 白名单内单层子目录下的单文件名，如 out/报告-brief-xxx.docx。
    拒绝：空名、绝对路径、盘符路径、UNC ``\\\\host\\share``、``..``、多层嵌套、
    白名单外的任意子目录。realpath 后再判一次第一级目录名在白名单内，以挡掉符号链接逃逸。
    """
    if not name:
        return None
    # 归一化分隔符：\\ → /（先判 UNC / 盘符，再做分隔符归一）
    if name.startswith("\\\\") or (len(name) >= 2 and name[1] == ":" and name[0].isalpha()):
        return None
    name = name.replace("\\", "/")
    if name.startswith("/") or name.startswith("//") or name in (".", ".."):
        return None
    if ".." in name.split("/"):
        return None
    parts = name.split("/")
    if not all(parts):
        return None
    cdir_real = os.path.realpath(cdir)
    if len(parts) == 1:
        # 根级单文件名：不含斜杠
        p = os.path.realpath(os.path.join(cdir_real, parts[0]))
        if not p.startswith(cdir_real + os.sep) or not os.path.isfile(p):
            return None
        return p
    if len(parts) == 2 and parts[0] in _CASE_SUBDIR_WHITELIST and parts[1]:
        # 白名单单层子目录下的单文件名
        p = os.path.realpath(os.path.join(cdir_real, parts[0], parts[1]))
        if not p.startswith(cdir_real + os.sep) or not os.path.isfile(p):
            return None
        rel = os.path.relpath(p, cdir_real)
        if rel == ".." or rel.startswith(".." + os.sep):
            return None
        if rel.split(os.sep)[0] not in _CASE_SUBDIR_WHITELIST:
            return None
        return p
    return None


def case_alert_meta(root: str, cid: str) -> dict:
    """读案件目录里的 alert.json（告警元数据）；非告警案件返回 {}。

    告警域已拆到独立库 alerts.db（由 alert 服务拥有），平台侧不再查 alerts 表，
    ingest 归属、source、merged 一律从案件目录的 alert.json 读——避免跨库/跨容器依赖。
    """
    d = safe_case(root, cid)
    if not d:
        return {}
    try:
        meta = read_json(os.path.join(d, "alert.json"))
    except (OSError, ValueError):
        return {}
    return meta if isinstance(meta, dict) else {}


def alert_investigate_task(meta: dict, target: dict | None = None) -> str:
    """v1.5.33：告警页「一键发起调查」的任务文本（与向导 wzTask 同一版式）。

    meta = 案件目录里的 alert.json；target = 凭据管理里 host 等于告警 asset 的匹配项（可无）。
    这里只组装文本，不决定权限/授权：调用方固定 allow_write=True、allow_exec=False、18 步。
    """
    meta = meta if isinstance(meta, dict) else {}
    target = target if isinstance(target, dict) else {}
    source = str(meta.get("source") or "").strip() or "告警"
    aid = str(meta.get("alert_id") or "").strip()
    title = str(meta.get("title") or "").strip() or "（告警未提供标题）"
    asset = str(meta.get("asset") or "").strip()
    host = asset or str(target.get("host") or "").strip()
    user = str(target.get("user") or "").strip()
    osn = str(target.get("os") or "").strip().lower()
    rule = str(meta.get("rule") or "").strip()
    sev = str(meta.get("severity") or "").strip()
    at = str(meta.get("occurred_at") or meta.get("ingested_at") or "").strip()
    out = ["【告警来源】%s%s" % (source, (" · " + aid) if aid else "")]
    if host:
        out.append("【目标机】%s%s" % (host, ("（账号 %s）" % user) if user else ""))
        if osn:
            out.append("【目标机系统】%s" % ("Windows（用 WinRM / vmrun 通道，不要用 ssh）"
                                            if osn == "windows" else "Linux（用 ssh 通道）"))
    else:
        out.append("【目标机】告警未给出资产：先向告警来源核实资产；无法确认时按现场线索说明")
    if rule:
        out.append("【触发规则】%s" % rule)
    if sev:
        out.append("【告警级别】%s" % sev)
    if at:
        out.append("【告警时间】%s" % at)
    out.append("【关注证据面】全部")
    out.append("【产出要求】Word(.docx) · 详版模板 · 含处置建议")
    out.append("【现场情况】收到告警「%s」。请围绕这条告警开展应急响应排查：先核实告警指向的资产 / 行为是否真实存在，"
               "再按关注证据面逐项取证，最后给出结论与处置建议。" % title)
    return "\n".join(out)


def _alert_target_for_asset(asset) -> dict | None:
    """凭据管理里 host 与告警 asset 相同的目标（用于带账号/口令发起调查）；没有返回 None。"""
    a = str(asset or "").strip().lower()
    if not a:
        return None
    try:
        for tg in load_targets():
            if str(tg.get("host") or "").strip().lower() == a and str(tg.get("id") or "").strip():
                return tg
    except Exception:                                       # noqa: BLE001
        return None
    return None


def list_cases(root: str) -> list[dict]:
    out = []
    if not os.path.isdir(root):
        return out
    for name in sorted(os.listdir(root)):
        # ★ 隐藏目录不是案件：实测把案件改名成 .xxx 后，列表仍把它列出来，
        #   界面上会出现一个点开头的"案件"。顺手挡掉备份/临时目录。
        if name.startswith("."):
            continue
        d = safe_case(root, name)
        if not d:
            continue
        run = read_json(os.path.join(d, "run.json"))
        alert = read_json(os.path.join(d, "alert.json"))
        out.append({"id": name, "task": run.get("task", ""), "ok": run.get("ok"),
                    "at": run.get("at", ""),
                    "owner": load_state(d).get("owner", ""),
                    "source": alert.get("source", ""),
                    "merged": len(alert.get("merged") or []),
                    "state": load_state(d).get("state", "草稿")})   # P1 状态流 + v1.4 GAP-001 owner/source + 归并条数
    return out


def _shutil_copy(src: str, dst: str) -> None:
    """拷贝文件（保留时间戳），用于报告版本归档。"""
    import shutil
    shutil.copy2(src, dst)


def _targets_path() -> str:
    """目标机凭据清单落点：与主库同目录的 targets.json（0600）。"""
    dbp = os.environ.get("IR_HUNTER_DB") or os.path.join(os.getcwd(), "_data", "irhunter.db")
    return os.path.join(os.path.dirname(os.path.abspath(dbp)), "targets.json")


def load_targets() -> list[dict]:
    try:
        with open(_targets_path(), "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def save_targets(items: list[dict]) -> None:
    p = _targets_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(items, f, ensure_ascii=False, indent=2)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


def public_target(t: dict) -> dict:
    """对外只暴露有无口令，绝不返回口令本身。"""
    return {"id": t.get("id"), "os": t.get("os") or "linux",
            "host": t.get("host"), "user": t.get("user") or "",
            "note": t.get("note") or "", "has_pw": bool(t.get("pw")),
            "updated": t.get("updated") or ""}


def _winrm_probe(host: str, user: str, pw: str, reach: list) -> dict:
    """Windows 目标机真登录探测（v1.5）：pywinrm 先 ntlm 后 basic，拿到主机名才算「通」。

    v1.5.40（边界场景实测）：① 登录成功后确认账号是不是管理员 —— 非 Administrator 返回 ok False
    并说清楚「能登录 ≠ 能采集」；② 中文系统名用 UTF-8 输出（之前显示 Microsoft Windows 10 ???）；
    ③ 「认证被拒」并列三种原因：口令错 / UAC 远程限制（LocalAccountTokenFilterPolicy=0）/
    账号不在 Administrators 或 Remote Management Users 组。
    """
    ports = ",".join(map(str, reach))
    if not pw:
        return {"ok": False,
                "detail": "WinRM 端口可达：%s，但没有登录口令，未验证登录。填写登录口令后重测" % ports}
    try:
        import winrm  # noqa: F401
    except ImportError:
        return {"ok": True,
                "detail": "WinRM 端口可达：%s（平台镜像缺 pywinrm，未验证登录）" % ports}
    port = 5985 if 5985 in reach else 5986
    scheme = "http" if port == 5985 else "https"
    errs = []
    nonadmin = None
    probe_cmd = ("try{[Console]::OutputEncoding=[Text.Encoding]::UTF8}catch{};"
                 "$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); "
                 "[string]$env:COMPUTERNAME + '|' + [string]((Get-CimInstance Win32_OperatingSystem).Caption) + '|' + "
                 "[string]$p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)")
    for tr in ("ntlm", "basic"):
        try:
            s = winrm.Session("%s://%s:%d/wsman" % (scheme, host, port),
                              auth=(user or "", pw), transport=tr,
                              server_cert_validation="ignore",
                              read_timeout_sec=20, operation_timeout_sec=15)
            r = s.run_ps(probe_cmd)
            if r.status_code == 0:
                txt = (r.std_out or b"").decode("utf-8", "replace").strip()
                if txt:
                    _parts = txt.split("|")
                    nm = (_parts[0] if len(_parts) > 0 else "").strip()
                    cap = (_parts[1] if len(_parts) > 1 else "").strip()
                    adm = (_parts[2] if len(_parts) > 2 else "").strip().lower()
                    if adm == "false":
                        nonadmin = (tr, nm, cap)
                        break
                    return {"ok": True,
                            "detail": "WinRM 登录成功（%s）：主机名 %s · %s"
                                      % (tr, nm, cap or "Windows")}
            e = (r.std_err or b"").decode("utf-8", "replace").strip()[:200]
            errs.append("%s 被拒：%s" % (tr, e or ("rc=%d" % r.status_code)))
        except Exception as e:  # noqa: BLE001
            errs.append("%s 失败：%s" % (tr, str(e)[:200]))
    if nonadmin:
        return {"ok": False,
                "detail": "WinRM 登录成功（%s），但该账号不是管理员（非 Administrator）：主机名 %s · %s —— "
                          "WinRM 能连上只说明网络和口令对了；采集脚本需要管理员权限"
                          "（事件日志导出、服务/注册表读取会被拒）。请改用目标机本地管理员账号。"
                          % (nonadmin[0], nonadmin[1], nonadmin[2] or "Windows")}
    j = " ".join(errs).lower()
    hint = ""
    if ("timeout" in j or "timed out" in j or "connection refused" in j or "max retries exceeded" in j
            or "failed to establish" in j or "connectionerror" in j):
        hint = ("（连接失败/超时：确认目标机 WinRM 服务在跑、防火墙放行 5985；"
                "只开了 HTTPS 的机器会在 5986 上探测，自签证书可）")
    elif "certificate_verify_failed" in j or "sslcertverificationerror" in j:
        hint = "（HTTPS 证书校验失败：本探测已忽略自签证书，请确认 5986 是 WinRM HTTPS 监听）"
    elif ("401" in j or "unauthorized" in j or "badcredentials" in j
            or "credentials were rejected" in j or "invalidcredentials" in j):
        hint = ("（认证被拒：目标机已连上但凭据被拒——三种可能：① 账号或口令不对；"
                "② 口令对、账号是本地管理员但目标机开着 UAC 远程限制"
                "（LocalAccountTokenFilterPolicy=0，默认）→ 管理员在目标机把它设为 1 后重试；"
                "③ 账号不在 Administrators / Remote Management Users 组）")
    elif "unencrypted" in j:
        hint = ("（目标机只允许 Basic + 未加密：需 Set-Item WSMan:\\localhost\\Service\\Auth\\Basic "
                "-Value $true 且 AllowUnencrypted=$true）")
    return {"ok": False, "detail": "WinRM 登录失败%s：%s" % (hint, " / ".join(errs))}


def test_target(host: str, user: str, pw: str, os_name: str) -> dict:
    """凭据连通性测试：Linux 试 sshd+登录，Windows 试 WinRM 端口。"""
    import socket
    host = (host or "").strip()
    if not host:
        return {"ok": False, "detail": "缺少目标机 IP"}
    osn = "windows" if str(os_name or "").lower() == "windows" else "linux"
    ports = [5985, 5986] if osn == "windows" else [22]
    reach = []
    for p in ports:
        sk = socket.socket()
        sk.settimeout(3)
        try:
            sk.connect((host, p))
            reach.append(p)
        except OSError:
            pass
        finally:
            try:
                sk.close()
            except OSError:
                pass
    if not reach:
        hint = ("Windows 需 WinRM 5985/5986（目标机要 Enable-PSRemoting）"
                if osn == "windows" else "Linux 需 sshd 在 22 端口")
        return {"ok": False, "detail": "端口不可达：%s —— %s" % (",".join(map(str, ports)), hint)}
    if osn == "windows":
        # v1.5：不再只探端口——真登录一次，拿到主机名才算「通」
        return _winrm_probe(host, user, pw, reach)
    if not pw:
        return {"ok": True, "detail": "SSH 端口 22 可达（未提供口令，未验证登录）"}
    try:
        import paramiko
    except ImportError:
        return {"ok": True, "detail": "SSH 端口 22 可达（平台无 paramiko，未验证登录）"}
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        c.connect(host, port=22, username=(user or ""), password=pw, timeout=6,
                  banner_timeout=6, auth_timeout=6, allow_agent=False, look_for_keys=False)
        _in, out, _err = c.exec_command("uname -sr; id -un", timeout=6)
        info = out.read().decode("utf-8", "replace").strip().replace("\n", " / ")
        return {"ok": True, "detail": "登录成功：%s" % (info or "已认证")}
    except Exception as e:                                  # noqa: BLE001
        return {"ok": False, "detail": "登录失败：%s: %s" % (type(e).__name__, e)}
    finally:
        try:
            c.close()
        except Exception:                                   # noqa: BLE001
            pass


def resolve_target_pw(body: dict) -> str:
    """按 target_id 取已保存口令；取不到再用请求里的 target_pw。"""
    tid = str(body.get("target_id") or "").strip()
    if tid:
        for t in load_targets():
            if t.get("id") == tid and t.get("pw"):
                return str(t["pw"])[:256]
    return str(body.get("target_pw") or "")[:256]


def _iso_mtime(path: str) -> str:
    """文件修改时间（本地时区 ISO 秒）。报告列表要显示「生成时间」，此前一律空。"""
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(os.path.getmtime(path)))
    except OSError:
        return ""


def _faces_payload(coverage) -> tuple:
    """v1.5.17 ④：把 coverage 账本折算成 16 个关注面的三态看板。

    映射表只在 ir_faces 维护，前端不重复维护（避免 JS/Python 两份口径漂移）。
    任何异常都退化成空看板，不许因为账本形状怪就把 /api/case 打挂。
    """
    try:
        from ir_faces import face_board, board_stats
    except Exception:                                       # noqa: BLE001
        try:
            from .ir_faces import face_board, board_stats
        except Exception:                                   # noqa: BLE001
            return [], {}
    try:
        return face_board(coverage), board_stats(coverage)
    except Exception:                                       # noqa: BLE001
        return [], {}


def _faces_gap(coverage) -> tuple:
    """v1.5.17 ④：报告首段用的缺口行（未覆盖/已放弃 + 原因）与账本里的额外类。"""
    try:
        from ir_faces import gap_lines, extra_classes
    except Exception:                                       # noqa: BLE001
        try:
            from .ir_faces import gap_lines, extra_classes
        except Exception:                                   # noqa: BLE001
            return [], []
    try:
        return gap_lines(coverage), extra_classes(coverage)
    except Exception:                                       # noqa: BLE001
        return [], []


def _chain_svg(d: str) -> str:
    """v1.5.17 ⑤：攻击链路图落点（案件根或 out/），返回相对名，没有返回空串。"""
    for rel in ("报告.svg", "attack_path.svg", "out/报告.svg", "out/attack_path.svg"):
        p = os.path.join(d, rel.replace("/", os.sep))
        try:
            if os.path.isfile(p) and os.path.getsize(p) > 0:
                return rel
        except OSError:
            continue
    return ""


def case_detail(root: str, cid: str) -> dict | None:
    d = safe_case(root, cid)
    if not d:
        return None
    audit = read_json(os.path.join(d, "audit.json")).get("records") or []
    last = read_json(os.path.join(d, "last_submit.json"))
    files = []
    for fn in CASE_FILES:
        p = os.path.join(d, fn)
        if os.path.exists(p):
            files.append({"name": fn, "size": os.path.getsize(p), "source": "root",
                          "mtime": _iso_mtime(p)})
    # DEFECT-00X：把 out/ 下的生成产物纳入 files（source=generated），
    # 供 /file 与 /api/preview 用 out/<name> 前缀定位（前端已用 encodeURIComponent 透传）。
    # ★ v1.4.22：历史版本报告（续查归档）也进 files，产物页签可见可下载
    try:
        for fn in sorted(os.listdir(d)):
            if fn.startswith("报告-v") and fn.endswith(".md"):
                pv = os.path.join(d, fn)
                if os.path.isfile(pv):
                    files.append({"name": fn, "size": os.path.getsize(pv),
                                  "source": "version", "mtime": _iso_mtime(pv)})
    except OSError:
        pass
    out_dir = os.path.join(d, "out")
    if os.path.isdir(out_dir):
        try:
            for fn in sorted(os.listdir(out_dir)):
                p = os.path.join(out_dir, fn)
                if os.path.isfile(p) and not fn.startswith(".") and not fn.endswith(".tmp.md"):
                    # name 统一用 / 分隔（跨平台可移植；/file 与 /api/preview 已归一化 \\→/）
                    files.append({"name": "out/" + fn, "size": os.path.getsize(p),
                                  "source": "generated", "mtime": _iso_mtime(p)})
        except OSError:
            pass
    # ★ v1.5.17 ④ 证据面覆盖看板：账本类名 → 16 个关注面（映射只在 ir_faces 维护）
    _faces, _fstats = _faces_payload((last or {}).get("coverage") if isinstance(last, dict) else None)
    # ★ v1.5.21 研判明细重做·数据层：证据不再靠人工填。从「结论引用的 seq」+「采集产物」自动派生证据条目
    _evid_auto = []
    try:
        _claims = (last or {}).get("claims") if isinstance(last, dict) else []
        for _i, _c in enumerate(_claims or [], 1):
            if not isinstance(_c, dict):
                continue
            _cites = _c.get("cites") or []
            for _j, _cite in enumerate(_cites or [""], 1):
                _evid_auto.append({
                    "id": "EV-A%d-%d" % (_i, _j),
                    "desc": str(_c.get("text") or "")[:300],
                    "source": "claim·" + str(_c.get("state") or ""),
                    "ref": str(_cite or ""),
                    "auto": True,
                })
        for _f in files:
            if _f.get("source") == "generated":
                _evid_auto.append({"id": "EV-F-" + _f["name"], "desc": "采集/生成产物：" + _f["name"],
                                   "source": "file", "ref": _f["name"], "size": _f.get("size"), "auto": True})
        for _r in audit:
            if str(_r.get("tool") or "") in ("tool.remote", "ir_remote_run"):
                _evid_auto.append({"id": "EV-R-" + str(_r.get("seq")), "desc": "远程采集执行（seq %s）：%s" % (_r.get("seq"), str(_r.get("result_summary") or "")[:120]),
                                   "source": "audit", "ref": "seq:%s" % _r.get("seq"), "auto": True})
    except Exception:                                       # noqa: BLE001
        pass
    # ★ v1.5.23：攻击时间线优先取提交时的结构化 timeline（时间/事件/证据引用）；
    #   没有才退回 v1.5.21 的报告小节解析（兼容老案件）。都不是工具执行顺序。
    _attack_events = []
    try:
        _tl = (last or {}).get("timeline") if isinstance(last, dict) else None
        if isinstance(_tl, list):
            for _it in _tl:
                if not isinstance(_it, dict):
                    continue
                _e = str(_it.get("event") or _it.get("title") or "").strip()
                if not _e:
                    continue
                _cs = _it.get("cites") or []
                if isinstance(_cs, str):
                    _cs = [_cs]
                _attack_events.append({"title": _e,
                                       "time": str(_it.get("time") or "").strip(),
                                       "cites": [str(x).strip() for x in _cs if str(x).strip()],
                                       "kind": "timeline"})
    except Exception:                                       # noqa: BLE001
        pass
    if not _attack_events:
        try:
            _rp = os.path.join(d, "报告.md")
            if os.path.isfile(_rp):
                _md = open(_rp, "r", encoding="utf-8", errors="replace").read()
                for _ln in _md.splitlines():
                    _t = _ln.strip()
                    if _t.startswith("### "):
                        _attack_events.append({"title": _t[4:].strip(), "kind": "finding"})
                    elif ("时间" in _t or "T+" in _t) and _t.startswith(("- ", "* ")):
                        _attack_events.append({"title": _t[2:].strip(), "kind": "time"})
        except Exception:                                   # noqa: BLE001
            pass
    # ★ v1.5.22 研判摘要卡：从报告正文抽「处置建议」「影响范围」小节（没有就空，不编造）
    _advice, _impact = [], []
    try:
        _rp2 = os.path.join(d, "报告.md")
        if os.path.isfile(_rp2):
            _md2 = open(_rp2, "r", encoding="utf-8", errors="replace").read()
            _cur2 = ""
            for _l2 in _md2.splitlines():
                _t2 = _l2.strip()
                if _t2.startswith("## "):
                    _cur2 = _t2[3:].strip(); continue
                if _cur2 and (_t2.startswith("- ") or _t2.startswith("* ")):
                    if "处置" in _cur2 or "建议" in _cur2:
                        _advice.append(_t2[2:].strip())
                    elif "影响" in _cur2:
                        _impact.append(_t2[2:].strip())
    except Exception:                                       # noqa: BLE001
        pass
    _audit_out = [{"seq": r.get("seq"), "tool": r.get("tool"), "ts": r.get("ts"),
                   "hash": r.get("hash"), "prev": r.get("prev"),
                   "args": r.get("args"), "result_sha": r.get("result_sha"),
                   "result_summary": r.get("result_summary")} for r in audit]
    _run_out = read_json(os.path.join(d, "run.json"))
    _state_out = load_state(d)
    _chain_out = _chain_svg(d)
    # ★ v1.5.24：正式报告模型（六章）——网页「研判报告」页签与 Word 报告同源
    _rm = {}
    try:
        from ir_report_model import build as _build_report_model
        _rm = _build_report_model(root, cid, d, {
            "evidences_auto": _evid_auto, "attack_events": _attack_events,
            "advice": _advice, "impact": _impact, "audit": _audit_out,
            "files": files, "faces": _faces, "face_stats": _fstats,
            "chain_svg": _chain_out, "run": _run_out, "submit": last,
            "state": _state_out}, template="full")
    except Exception:                                       # noqa: BLE001
        _rm = {}
    return {"id": cid, "root": d, "evidences_auto": _evid_auto, "attack_events": _attack_events,
            "advice": _advice, "impact": _impact,
            "run": _run_out,
            "audit": _audit_out,
            "submit": last, "files": files,
            "faces": _faces, "face_stats": _fstats,
            "chain_svg": _chain_out,
            "state": _state_out,        # P1 状态流：{state,history,updated_at}
            "report_model": _rm}        # v1.5.24 六章报告模型（Word 报告同源）


def _report_state(md: str) -> tuple[str, int]:
    """报告内容三态判定（供前端区分「无报告 / 只有占位壳 / 正文完整」）。

    返回 (state, chars)：
      state = "placeholder" | "full"
      chars = 去掉 markdown 标记与空白后的实质字符数（用于给用户看「多少字」）

    判据只看实质字符数：只有标题/空壳的报告在界面上看起来像「打不开」，
    实质字符 < REPORT_FULL_MIN_CHARS 一律按 placeholder 处理，前端据此提示
    「报告未生成完整正文」而不是渲染一个空壳。不做任何内容编造。
    """
    body = re.sub(r"^\s{0,3}(#{1,6}|>|[-*+]|\d+\.)\s*", "", md or "", flags=re.M)
    body = re.sub(r"[\s`*_~\[\]()#>|-]+", "", body)
    n = len(body)
    return ("full" if n >= REPORT_FULL_MIN_CHARS else "placeholder"), n


# 门禁退回码 → 给用户看的原因（白话）。码值定义见 ir_mcp_server.submit_report。
GATE_REASONS = {
    1: "覆盖账本有未决项，结论不能收工",
    3: "结论引用了链上不存在的证据（编造）",
    4: "报告正文过短或没有有效结论（空交付）",
}


def _remote_state(d: str) -> tuple:
    """★ v1.4.40：远程采集到底有没有真执行。

    只有 args.execute=true 才是真下发；只带 approve 的是 DRY-RUN（演练），
    上传 / 执行 / 回收都没发生，采集到的是平台自身环境。
    返回 (attempted, executed)。
    """
    recs = read_json(os.path.join(d, "audit.json")).get("records") or []
    # v1.5.14: 采集走工具容器后审计统一记成 tool.remote（args.tool=ir_remote_run, args.code=0）
    # 原实现只认 tool == "ir_remote_run"，导致远程采集成功仍被判「未取得目标机证据」
    def _is_remote(r):
        t = str(r.get("tool") or "")
        if t == "ir_remote_run":
            return True
        if t == "tool.remote":
            a = r.get("args") or {}
            return str(a.get("tool") or "") == "ir_remote_run"
        return False
    _remote = [r for r in recs if _is_remote(r)]
    _exec = any((r.get("args") or {}).get("execute") is True for r in _remote) or \
            any(str(r.get("tool") or "") == "tool.remote" and int((r.get("args") or {}).get("code") or 0) == 0
                for r in _remote)
    return bool(_remote), _exec


def report_detail(root: str, cid: str) -> dict:
    """案例攻击报告全文（供前端直接渲染，不必再点开产物预览）。

    返回 {"exists","name","ok","markdown","html","state","chars",
          "blocked","gate_code","gate_reason","source","rejected"}。

    ★ 关键（2026-12-13 实测）：门禁被拦时正文落在 报告.退回.md，正式 报告.md 只有 33B 占位；
      先前只读 报告.md ⇒ 用户看到白屏「(待填)」，6168 字节的正文躺在盘上没人读。
      此处兜底读退回稿，并带出退回原因，绝不让已经写好的正文消失。
    """
    d = safe_case(root, cid)
    if not d:
        return {"exists": False, "name": "", "ok": None, "markdown": "", "html": "",
                "state": "missing", "chars": 0, "blocked": False, "gate_code": None,
                "gate_reason": "", "source": "", "rejected": False}
    last = read_json(os.path.join(d, "last_submit.json"))
    ok = read_json(os.path.join(d, "run.json")).get("ok")
    code = last.get("code") if isinstance(last, dict) else None
    if not isinstance(code, int):
        code = None

    def _read(fp):
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    # ★ 远程采集是否真的执行了：args.execute=true 才是真下发；只有 approve 的是 DRY-RUN。
    remote_attempted, remote_executed = _remote_state(d)

    md = _read(os.path.join(d, "报告.md"))
    name = "报告.md"
    state, chars = _report_state(md) if md.strip() else ("missing", 0)
    rejected = False
    if not md.strip() or chars < REPORT_FULL_MIN_CHARS:
        rmd = _read(os.path.join(d, "报告.退回.md"))
        if rmd.strip():
            md, name, rejected = rmd, "报告.退回.md", True
            state, chars = _report_state(md)
    if not md.strip():
        return {"exists": False, "name": "报告.md", "ok": ok, "markdown": "", "html": "",
                "state": "missing", "chars": 0, "blocked": code not in (None, 0),
                "gate_code": code, "gate_reason": GATE_REASONS.get(code, ""),
                "source": "", "rejected": False,
                "remote_attempted": remote_attempted, "remote_executed": remote_executed,
                "target_pw": bool(os.environ.get("IR_TARGET_PW"))}
    return {"exists": True, "name": name, "ok": ok, "markdown": md, "html": _md_to_html(md),
            "state": state, "chars": chars,
            "blocked": rejected or (code not in (None, 0)),
            "gate_code": code, "gate_reason": GATE_REASONS.get(code, ""),
            "source": name, "rejected": rejected,
            "remote_attempted": remote_attempted, "remote_executed": remote_executed,
            "target_pw": bool(os.environ.get("IR_TARGET_PW"))}


# 报告「正文完整」的最小实质字符数：低于此值视为占位壳（只有标题/少量占位文字）。
# 依据：docs/19 实测 case-demo-001 报告仅 163 字，视觉上像「打不开」，需前端区分空态。
REPORT_FULL_MIN_CHARS = 200


# ── F-05 报告模板与生成（业务闭环，零第三方依赖）────────────────────
REPORT_TEMPLATES = [
    {"id": "brief", "name": "简版报告", "description": "事件概述 / 应急响应过程 / 事件影响评估 / 安全建议与改进措施 / 结论 / 附件（精简条目）",
     "sections": ["事件概述", "应急响应过程", "事件影响评估", "安全建议与改进措施", "结论", "附件"]},
    {"id": "full", "name": "正式版报告", "description": "事件概述 / 应急响应过程 / 事件影响评估 / 安全建议与改进措施 / 结论 / 附件（完整条目与哈希）",
     "sections": ["事件概述", "应急响应过程", "事件影响评估", "安全建议与改进措施", "结论", "附件"]},
]
REPORT_FMT_VALID = ("md", "docx")


def _report_md_data(d: str, cid: str) -> dict:
    """取真实数据供模板填充：报告正文/证据链/结论/IOC。缺数据不编造。"""
    audit = read_json(os.path.join(d, "audit.json")).get("records") or []
    last = read_json(os.path.join(d, "last_submit.json"))
    claims = last.get("claims") if isinstance(last, dict) else None
    iocs = list_mod(d, "iocs")
    return {
        "report": _report_detail_raw(d),
        "audit": audit,
        "claims": claims if isinstance(claims, list) else [],
        "iocs": iocs,
    }


def _report_detail_raw(d: str) -> dict:
    """报告正文原文（d 已是案例目录）。

    ★ v1.4.9：交付检验拦下时正文落在 报告.退回.md，正式 报告.md 只剩几十字节占位。
      生成报告（Word / Markdown）也必须读退回稿，否则用户点「生成报告」只能拿到空壳。
    """
    def _rd(fp):
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    p = os.path.join(d, "报告.md")
    md = _rd(p) if os.path.isfile(p) else None
    if md is None or len(md.strip().encode("utf-8")) < REPORT_FULL_MIN_CHARS:
        rp = os.path.join(d, "报告.退回.md")
        if os.path.isfile(rp):
            rmd = _rd(rp)
            if rmd and rmd.strip():
                return {"exists": True, "markdown": rmd,
                        "source": "报告.退回.md", "rejected": True}
    if md is None:
        return {"exists": False, "markdown": "", "source": "", "rejected": False}
    return {"exists": True, "markdown": md, "source": "报告.md", "rejected": False}


def _report_docx_inproc(script: str, tmp_md: str, out_fp: str) -> tuple[bool, str]:
    """进程内调用 report_to_docx.py 生成 docx（源码态/打包态通用）。

    ★ 打包态 bug（v1.1.1 冒烟发现）：PyInstaller 下 sys.executable 是 irhunter.exe
      而非 python.exe，子进程 `[sys.executable, script, ...]` 会把脚本路径当成
      irhunter 的子命令（selftest/prompt/run/doctor/tools）而失败，/api/api_doc.docx 500。
      PyInstaller 也不打包独立 python.exe，故无法回退子进程解释器。
      ⇒ 改为当前进程内 import report_to_docx（纯标准库，顶层零第三方依赖）并调 main()。
    """
    import contextlib
    import io as _io
    # ★ v1.5.24：改用平台自带 app/ir_report_docx.py（按正式报告模板调整排版：
    #   黑体 22/16/13.5pt 标题、宋体 12pt 正文、1.5 倍行距、首行缩进 2 字符、页眉）
    app_dir = os.path.dirname(os.path.abspath(__file__))
    if app_dir not in sys.path:
        sys.path.insert(0, app_dir)
    try:
        import ir_report_docx as report_to_docx
    except Exception as e:                                  # noqa: BLE001
        return False, "import ir_report_docx 失败：%s: %s" % (type(e).__name__, e)
    buf = _io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            rc = report_to_docx.main([tmp_md, "-o", out_fp, "--skip-gate"])
    except Exception as e:                                  # noqa: BLE001
        return False, "%s: %s" % (type(e).__name__, e)
    if rc != 0 or not os.path.isfile(out_fp):
        return False, (buf.getvalue() or "")[-400:] or ("退码 %d" % rc)
    return True, ""


def report_versions(d: str) -> dict:
    """v1.5.30：列出可对比的报告版本（当前 报告.md / 退回稿 / 草稿 / 历史 报告-vN.md）。只读。"""
    items = []

    def _add(name, kind):
        fp = os.path.join(d, name)
        if os.path.isfile(fp):
            try:
                sz = os.path.getsize(fp)
            except OSError:
                sz = 0
            items.append({"name": name, "kind": kind, "size": sz, "mtime": _iso_mtime(fp)})

    _add("报告.md", "current")
    _add("报告.退回.md", "rejected")
    _add("报告.草稿.md", "draft")
    vers = []
    try:
        vers = [fn for fn in os.listdir(d) if fn.startswith("报告-v") and fn.endswith(".md")]
    except OSError:
        vers = []

    def _vnum(n):
        try:
            return int(n.replace("报告-v", "").replace(".md", ""))
        except (ValueError, TypeError):
            return -1

    for fn in sorted(vers, key=_vnum, reverse=True):
        _add(fn, "version")
    return {"id": os.path.basename(d), "items": items, "current": "报告.md",
            "count": len(items), "versions": len(vers)}


def report_diff(d: str, a: str, b: str) -> dict:
    """v1.5.30：两份报告文本的块级差异（difflib，按行）。只读。
    返回 blocks: [{op: '='|'~'|'-'|'+', a: [...], b: [...]}]；added/removed 为行数。"""
    import difflib
    pa = _resolve_case_file(d, a)
    pb = _resolve_case_file(d, b)
    if not pa or not pb:
        return {"ok": False, "error": "文件不存在或不允许访问"}
    try:
        with open(pa, "r", encoding="utf-8", errors="replace") as f:
            ta = f.read().splitlines()
        with open(pb, "r", encoding="utf-8", errors="replace") as f:
            tb = f.read().splitlines()
    except OSError as e:
        return {"ok": False, "error": "读取失败：%s" % e}
    sm = difflib.SequenceMatcher(None, ta, tb, autojunk=False)
    blocks, added, removed = [], 0, 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        blocks.append({"op": {"equal": "=", "replace": "~", "delete": "-", "insert": "+"}[tag],
                       "a": ta[i1:i2], "b": tb[j1:j2]})
        if tag in ("replace", "delete"):
            removed += (i2 - i1)
        if tag in ("replace", "insert"):
            added += (j2 - j1)
    return {"ok": True, "a": a, "b": b, "a_lines": len(ta), "b_lines": len(tb),
            "added": added, "removed": removed, "blocks": blocks,
            "changed": bool(added or removed)}


def case_export_zip(d: str) -> bytes:
    """v1.5.19: 把一个案件的证据包打成 zip（报告/产物/审计链/结论/运行记录/状态）。
    只读：不写案件目录，返回字节给 HTTP 层下载。"""
    import io as _io
    import zipfile as _zip
    buf = _io.BytesIO()
    with _zip.ZipFile(buf, "w", _zip.ZIP_DEFLATED) as z:
        for fn in tuple(CASE_FILES) + ("case_state.json",):
            fp = os.path.join(d, fn)
            if os.path.isfile(fp):
                z.write(fp, fn)
        outd = os.path.join(d, "out")
        for base, _dirs, files in os.walk(outd):
            for fn in sorted(files):
                fp = os.path.join(base, fn)
                rel = os.path.relpath(fp, d).replace(os.sep, "/")
                try:
                    z.write(fp, rel)
                except OSError:
                    pass
    return buf.getvalue()


def generate_report(root: str, cid: str, template: str, fmt: str) -> tuple[bool, str, dict]:
    """生成报告到案件 out/。返回 (ok, file, {size,error})。

    ★ v1.5.24：正式报告按伙伴提供的模板改为**六章结构**（事件概述 / 应急响应过程 /
      事件影响评估 / 安全建议与改进措施 / 结论 / 附件），与网页「研判报告」页签同源
      （ir_report_model）；docx 用平台自带 ir_report_docx（黑体标题 + 宋体正文 +
      1.5 倍行距 + 首行缩进 + 页眉）。template ∈ brief|full；fmt ∈ md|docx。
    """
    d = safe_case(root, cid)
    if not d:
        return False, "", {"error": "案件不存在"}
    tpl = next((t for t in REPORT_TEMPLATES if t["id"] == template), None)
    if not tpl:
        return False, "", {"error": "未知模板：%s" % template}
    if fmt not in REPORT_FMT_VALID:
        return False, "", {"error": "未知格式：%s" % fmt}
    data = _report_md_data(d, cid)
    rej = bool((data.get("report") or {}).get("rejected"))
    _ra, _rex = _remote_state(d)
    no_target = not _rex
    det = case_detail(root, cid) or {}
    try:
        from ir_report_model import build as _brm
        model = _brm(root, cid, d, det, template)
    except Exception:                                       # noqa: BLE001
        model = det.get("report_model") or {}
    if not model.get("chapters"):
        return False, "", {"error": "报告模型生成失败"}
    try:
        from ir_report_model import to_markdown as _rm_md
    except Exception as e:                                  # noqa: BLE001
        return False, "", {"error": "报告模型不可用：%s" % e}
    md = _rm_md(model)
    if rej:
        _l = read_json(os.path.join(d, "last_submit.json"))
        _c = _l.get("code") if isinstance(_l, dict) else None
        _w = ("> ⚠ 本稿未通过交付检验（%s）；正文来自 报告.退回.md，不能当正式报告对外。"
              % (GATE_REASONS.get(_c, "未通过交付检验") if isinstance(_c, int) else "未通过交付检验"))
        _parts = md.split("\n\n", 1)
        md = _parts[0] + "\n\n" + _w + "\n\n" + (_parts[1] if len(_parts) > 1 else "")
    os.makedirs(os.path.join(d, "out"), exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    base = "报告-%s-%s" % (template, ts)
    if fmt == "md":
        fp = os.path.join(d, "out", base + ".md")
        with open(fp, "w", encoding="utf-8", newline="\n") as f:
            f.write(md)
        return True, os.path.relpath(fp, d).replace("\\", "/"), {
            "size": os.path.getsize(fp), "rejected": rej, "no_target_evidence": no_target}
    tmp_md = os.path.join(d, "out", base + ".tmp.md")
    with open(tmp_md, "w", encoding="utf-8", newline="\n") as f:
        f.write(md)
    fp = os.path.join(d, "out", base + ".docx")
    try:
        ok, err = _report_docx_inproc("ir_report_docx.py", tmp_md, fp)
        if not ok:
            return False, "", {"error": err or "docx 生成失败"}
        return True, os.path.relpath(fp, d).replace("\\", "/"), {
            "size": os.path.getsize(fp), "rejected": rej, "no_target_evidence": no_target}
    except Exception as e:                                  # noqa: BLE001
        return False, "", {"error": "docx 生成失败：%s: %s" % (type(e).__name__, e)}
    finally:
        if os.path.isfile(tmp_md):
            try:
                os.remove(tmp_md)
            except OSError:
                pass


# ── API 文档 Word 导出（用户要求网页直接生成离线 Word）──────────────
# 每个 (path, method) 的语义补充：参数含义 / 请求示例 / 响应示例 / 错误码。
# openapi.json 提供路径+方法+摘要+参数类型，本表补齐「含义/示例/错误码」。
API_DOC_SPECS = {
    ("/api/v1/cases", "get"): {
        "params_desc": {"page": "页码，从 1 开始", "page_size": "每页条数，≤100",
                        "state": "按案件状态筛选（草稿/排查/报告/已结案等）",
                        "q": "按案件 ID / 现场情况模糊搜索"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/cases"
                    "?page=1&page_size=10' -H 'Authorization: Bearer <KEY>'"),
        "response": ('{"ok":true,"data":{"items":[{"id":"case-c1-001","state":"报告",'
                     '"ok":true,"at":"2026-12-07T16:49:00"}],"total":9,"page":1,'
                     '"page_size":10},"meta":{"request_id":"..."}}'),
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("429", "rate_limited", "超过 60 次/分限流")]},
    ("/api/v1/cases/{id}", "get"): {
        "params_desc": {"id": "案件 ID（路径参数）"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/cases/case-c1-001'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": ('{"ok":true,"data":{"id":"case-c1-001","audit":[...],'
                     '"submit":{...},"files":[...],"state":"报告"}}'),
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("404", "case_not_found", "案件不存在"),
                   ("403", "case_not_in_acl", "案件不在访问范围")]},
    ("/api/v1/cases/{id}/audit", "get"): {
        "params_desc": {"id": "案件 ID（路径参数）", "page": "页码", "page_size": "每页条数"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/cases/case-c1-001/audit'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": ('{"ok":true,"data":{"items":[{"seq":1,"tool":"ir_env_probe",'
                     '"ts":"2026-12-07T16:49:17"}],"total":17}}'),
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("404", "case_not_found", "案件不存在")]},
    ("/api/v1/cases/{id}/evidences", "get"): {
        "params_desc": {"id": "案件 ID（路径参数）"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/cases/case-c1-001/evidences'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"items":[{"id":"EV-0001","desc":"...","source":"..."}]}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("404", "case_not_found", "案件不存在")]},
    ("/api/v1/cases/{id}/iocs", "get"): {
        "params_desc": {"id": "案件 ID（路径参数）"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/cases/case-c1-001/iocs'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"items":[{"id":"IOC-0001","value":"evil.example.com","type":"domain"}]}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("404", "case_not_found", "案件不存在")]},
    ("/api/v1/cases/{id}/comments", "get"): {
        "params_desc": {"id": "案件 ID（路径参数）"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/cases/case-c1-001/comments'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"items":[{"id":"CM-0001","text":"...","author":"分析员"}]}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("404", "case_not_found", "案件不存在")]},
    ("/api/v1/cases/{id}/report", "get"): {
        "params_desc": {"id": "案件 ID（路径参数）"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/cases/case-c1-001/report'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"exists":true,"markdown":"# 报告...","ok":true}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("404", "case_not_found", "案件不存在")]},
    ("/api/v1/cases/{id}/state", "get"): {
        "params_desc": {"id": "案件 ID（路径参数）"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/cases/case-c1-001/state'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"state":"报告","history":[{"state":"草稿","at":"..."}]}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("404", "case_not_found", "案件不存在")]},
    ("/api/v1/tasks", "get"): {
        "params_desc": {"page": "页码", "page_size": "每页条数",
                        "status": "按状态筛选（pending/in_progress/done）",
                        "assignee": "按负责人筛选", "case_id": "按案件 ID 筛选"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/tasks?page=1'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"items":[{"id":1,"title":"复验","status":"pending"}],"total":0}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key")]},
    ("/api/v1/tasks/summary", "get"): {
        "params_desc": {},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/tasks/summary'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"pending":0,"in_progress":0,"done":0}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key")]},
    ("/api/v1/keys", "get"): {
        "params_desc": {},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/keys'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"keys":[{"id":1,"label":"my-key","role":"viewer"}]}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("403", "forbidden", "需要 admin 权限")]},
    ("/api/v1/keys", "post"): {
        "params_desc": {"label": "密钥标签（body）", "role": "角色（viewer/analyst/case_owner/auditor/admin，body）"},
        "request": ("curl -X POST 'http://127.0.0.1:8765/api/v1/keys'"
                    " -H 'Authorization: Bearer <KEY>' -H 'Content-Type: application/json'"
                    " -d '{\"label\":\"my-key\",\"role\":\"viewer\"}'"),
        "response": '{"ok":true,"data":{"id":2,"label":"my-key","key":"irh_<32hex>（明文仅一次）"}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("403", "forbidden", "需要 admin 权限"),
                   ("400", "validation_error", "参数非法")]},
    ("/api/v1/auth/audit", "get"): {
        "params_desc": {"limit": "最多返回条数（≤1000）", "page": "页码", "page_size": "每页条数"},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/auth/audit?limit=100'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"items":[{"who":"local","action":"report.generate","result":"ok"}]}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("403", "forbidden", "无审计权限")]},
    ("/api/v1/auth/audit/verify", "get"): {
        "params_desc": {},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/auth/audit/verify'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"ok":true,"first_bad_index":null,"total":32}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("403", "forbidden", "无审计权限")]},
    ("/api/v1/report_templates", "get"): {
        "params_desc": {},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/report_templates'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"templates":[{"id":"brief","name":"简版报告","sections":[...]}]}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key")]},
    ("/api/v1/report/generate", "post"): {
        "params_desc": {"case_id": "案件 ID（body，必填）", "template": "模板（brief/full，body）",
                        "format": "格式（md/docx，body）"},
        "request": ("curl -X POST 'http://127.0.0.1:8765/api/v1/report/generate'"
                    " -H 'Authorization: Bearer <KEY>' -H 'Content-Type: application/json'"
                    " -d '{\"case_id\":\"case-c1-001\",\"template\":\"brief\",\"format\":\"docx\"}'"),
        "response": '{"ok":true,"data":{"file":"out/报告-brief-<ts>.docx","size":3928}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key"),
                   ("403", "forbidden", "无导出权限"),
                   ("400", "validation_error", "参数非法"),
                   ("404", "case_not_found", "案件不存在")]},
    ("/api/v1/version", "get"): {
        "params_desc": {},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/version'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"version":"1.1.0","display":"v1.1.0"}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key")]},
    ("/api/v1/progress", "get"): {
        "params_desc": {},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/progress'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"ok":true,"data":{"on":false,"tools":0,"last":[]}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key")]},
    ("/api/v1/openapi.json", "get"): {
        "params_desc": {},
        "request": ("curl -X GET 'http://127.0.0.1:8765/api/v1/openapi.json'"
                    " -H 'Authorization: Bearer <KEY>'"),
        "response": '{"openapi":"3.0.3","info":{...},"paths":{...}}',
        "errors": [("401", "unauthorized", "缺少/无效 API Key")]},
}
API_DOC_ERRORS = [
    ("400", "bad_request / validation_error", "请求体不是合法 JSON，或参数校验失败"),
    ("401", "unauthorized / invalid_api_key", "缺少 Bearer Key，或 Key 无效/吊销/过期"),
    ("403", "forbidden / case_not_in_acl", "Key 角色无该权限，或案件不在访问范围"),
    ("404", "not_found / case_not_found", "接口或案件不存在"),
    ("429", "rate_limited", "超过 60 次/分限流（响应含 Retry-After）"),
]

# 每个 endpoint 的响应关键字段说明（字段 → 含义），充实 API 文档 Word
API_DOC_RESP_FIELDS = {
    ("/api/v1/cases", "get"): [
        ("data.items[]", "案件列表，每个含 id/state/ok/at/现场情况等"),
        ("data.items[].id", "案件 ID，如 case-c1-001"),
        ("data.items[].state", "案件状态：草稿/排查/报告/已结案"),
        ("data.items[].ok", "是否已生成报告（true/false）"),
        ("data.items[].at", "最后操作时间（ISO 8601）"),
        ("data.total", "符合条件的案件总数"),
        ("data.page", "当前页码"),
        ("data.page_size", "每页条数"),
        ("meta.request_id", "本次请求跟踪 ID")],
    ("/api/v1/cases/{id}", "get"): [
        ("data.id", "案件 ID"),
        ("data.audit", "证据链记录数组（seq/tool/at/action/summary）"),
        ("data.submit", "提交的研判结论（claims）"),
        ("data.files", "案件文件清单（报告.md/audit.json 等）"),
        ("data.state", "当前案件状态"),
        ("data.state.history", "状态流转历史（state/at）")],
    ("/api/v1/cases/{id}/audit", "get"): [
        ("data.items[]", "证据链记录，含 seq/tool/at/action/summary"),
        ("data.items[].seq", "证据序号（从 1 递增）"),
        ("data.items[].tool", "执行工具（如 ir_env_probe）"),
        ("data.total", "证据链总条数")],
    ("/api/v1/cases/{id}/evidences", "get"): [
        ("data.items[]", "证据列表，含 id/desc/source/at"),
        ("data.total", "证据总数")],
    ("/api/v1/cases/{id}/iocs", "get"): [
        ("data.items[]", "IOC 列表，含 id/value/type/note"),
        ("data.total", "IOC 总数")],
    ("/api/v1/cases/{id}/comments", "get"): [
        ("data.items[]", "评论列表，含 id/text/author/at"),
        ("data.total", "评论总数")],
    ("/api/v1/cases/{id}/report", "get"): [
        ("data.exists", "报告文件是否存在"),
        ("data.markdown", "报告 Markdown 全文"),
        ("data.ok", "报告是否完整（true/false）")],
    ("/api/v1/cases/{id}/state", "get"): [
        ("data.state", "当前状态"),
        ("data.history", "状态流转历史（state/at）")],
    ("/api/v1/tasks", "get"): [
        ("data.items[]", "任务列表，含 id/title/status/assignee/case_id"),
        ("data.items[].status", "任务状态：pending/in_progress/done"),
        ("data.total", "任务总数")],
    ("/api/v1/tasks/summary", "get"): [
        ("data.pending", "待办任务数"),
        ("data.in_progress", "进行中任务数"),
        ("data.done", "已完成任务数")],
    ("/api/v1/keys", "get"): [
        ("data.keys[]", "API Key 列表，含 id/label/role/created_at"),
        ("data.count", "Key 数量")],
    ("/api/v1/keys", "post"): [
        ("data.id", "新建 Key 的 id"),
        ("data.label", "Key 标签"),
        ("data.key", "明文 Key（仅此一次返回，形如 irh_<32hex>）"),
        ("data.role", "Key 角色")],
    ("/api/v1/auth/audit", "get"): [
        ("data.items[]", "审计记录，含 seq/ts/who/role/action/target/result/ip"),
        ("data.items[].action", "操作名（如 report.generate）"),
        ("data.total", "审计记录总数")],
    ("/api/v1/report_templates", "get"): [
        ("data.templates[]", "报告模板列表，含 id/name/sections"),
        ("data.templates[].sections", "模板章节数组（brief=4 章节、full=7 章节）")],
    ("/api/v1/report/generate", "post"): [
        ("data.file", "生成的报告相对路径，如 out/报告-brief-<ts>.docx"),
        ("data.size", "生成文件大小（字节）")],
    ("/api/v1/version", "get"): [
        ("data.version", "版本号，如 1.1.0"),
        ("data.display", "展示版本"),
        ("data.name", "产品名")],
    ("/api/v1/progress", "get"): [
        ("data.on", "是否正在运行（true/false）"),
        ("data.tools", "已执行工具数"),
        ("data.last", "最近操作列表"),
        ("data.report_bytes", "报告字节数")],
    ("/api/v1/openapi.json", "get"): [
        ("openapi", "OpenAPI 版本，3.0.3"),
        ("info", "文档元信息（title/version/description）"),
        ("paths", "全部接口路径定义")],
}


def api_doc_md(openapi: dict) -> str:
    """从 OpenAPI 字典生成 API 文档 Markdown（标题页/认证/错误码/逐 endpoint）。"""
    import re as _re
    ver = openapi.get("info", {}).get("version", current_version())
    title = openapi.get("info", {}).get("title", "猎影 IR-Hunter 第三方 API")
    base = openapi.get("servers", [{}])[0].get("url", "http://127.0.0.1:8765")
    L = []
    L.append("# %s API 文档" % PRODUCT_NAME)
    L.append("")
    L.append("版本：**%s**　生成时间：**%s**" % (ver, time.strftime("%Y-%m-%d %H:%M:%S")))
    L.append("")
    L.append("第三方可调用接口 v1。服务地址：`%s`。" % base)
    L.append("")
    L.append("---")
    L.append("")
    L.append("## 认证说明")
    L.append("")
    L.append("所有 `/api/v1/*` 接口需在请求头携带：`Authorization: Bearer <api_key>`。")
    L.append("")
    L.append("Key 生成（单机模式）：`python api_keys.py create --label <名字> --role <角色>`，明文仅显示一次。")
    L.append("")
    L.append("Key 角色与权限：`viewer`（只读）/ `analyst` / `case_owner` / `auditor`（审计）/ `admin`（全部）。")
    L.append("")
    L.append("限流：每 Key **60 次/分**，超限返回 HTTP 429 与 `Retry-After` 头。")
    L.append("")
    L.append("响应统一信封：成功 `{ok:true,data,meta}`，失败 `{ok:false,error,code}`。")
    L.append("")
    L.append("## 错误码表")
    L.append("")
    L.append("| HTTP | code | 含义 |")
    L.append("| --- | --- | --- |")
    for code, c, meaning in API_DOC_ERRORS:
        L.append("| %s | `%s` | %s |" % (code, c, meaning))
    L.append("")
    L.append("---")
    L.append("")
    # 逐 endpoint
    paths = openapi.get("paths", {})
    # 排序：保序但 cases/{id} 等带路径参数的自然排列
    for p, methods in paths.items():
        for meth, op in methods.items():
            if not isinstance(op, dict):
                continue
            spec = API_DOC_SPECS.get((p, meth), {})
            summary = op.get("summary", "")
            params = op.get("parameters", [])
            L.append("## %s %s" % (meth.upper(), p))
            L.append("")
            L.append("**%s**　`%s %s`" % (summary, meth.upper(), p))
            L.append("")
            L.append("### 参数")
            L.append("")
            pd = spec.get("params_desc", {})
            if params:
                # openapi 有参数定义：用 openapi（保序+类型+必填），含义从 SPECS 补
                L.append("| 名称 | 位置 | 类型 | 必填 | 含义 |")
                L.append("| --- | --- | --- | --- | --- |")
                for pa in params:
                    nm = pa.get("name", "")
                    loc = pa.get("in", "")
                    typ = (pa.get("schema") or {}).get("type", "")
                    req = "是" if pa.get("required") else "否"
                    L.append("| `%s` | %s | %s | %s | %s |" %
                             (nm, loc, typ, req, pd.get(nm, "—")))
            elif pd:
                # openapi 未写参数但 SPECS 有：补完整参数表（位置/类型推断）
                L.append("| 名称 | 位置 | 类型 | 必填 | 含义 |")
                L.append("| --- | --- | --- | --- | --- |")
                for nm, desc in pd.items():
                    # 推断位置：路径参数 in path；请求示例带 -d 的为 body；否则 query
                    if ("{%s}" % nm) in p:
                        loc, typ, req = "path", "string", "是"
                    elif "-d '" in spec.get("request", ""):
                        loc, typ, req = "body", "string", "是" if nm in ("case_id",) else "否"
                    else:
                        loc, typ, req = "query", "string", "否"
                    L.append("| `%s` | %s | %s | %s | %s |" % (nm, loc, typ, req, desc))
            else:
                L.append("无参数。")
            L.append("")
            L.append("### 请求示例")
            L.append("")
            L.append("```bash")
            L.append(spec.get("request", "# （示例见 openapi.json 或按上述参数构造）"))
            L.append("```")
            L.append("")
            L.append("### 响应示例")
            L.append("")
            L.append("```json")
            L.append(spec.get("response", "{}"))
            L.append("```")
            L.append("")
            rf = API_DOC_RESP_FIELDS.get((p, meth))
            if rf:
                L.append("### 响应字段说明")
                L.append("")
                L.append("| 字段 | 含义 |")
                L.append("| --- | --- |")
                for fn, fd in rf:
                    L.append("| `%s` | %s |" % (fn, fd))
                L.append("")
            errs = spec.get("errors")
            if errs:
                L.append("### 可能错误")
                L.append("")
                L.append("| HTTP | code | 含义 |")
                L.append("| --- | --- | --- |")
                for code, c, meaning in errs:
                    L.append("| %s | `%s` | %s |" % (code, c, meaning))
                L.append("")
    return "\n".join(L)


def api_doc_to_docx(openapi: dict, out_fp: str) -> tuple[bool, str]:
    """生成 API 文档 Word（复用专家包 report_to_docx.py，纯标准库）。"""
    md = api_doc_md(openapi)
    tmp_md = out_fp + ".tmp.md"
    try:
        with open(tmp_md, "w", encoding="utf-8", newline="\n") as f:
            f.write(md)
        from paths import pkg_root
        script = os.path.join(pkg_root(), "skills", "incident-response", "scripts",
                              "report_to_docx.py")
        if not os.path.isfile(script):
            return False, "docx 生成脚本缺失：%s" % script
        # ★ 进程内调用（打包态 sys.executable 是 irhunter.exe，子进程跑脚本会把它当子命令）
        ok, err = _report_docx_inproc(script, tmp_md, out_fp)
        if not ok:
            return False, err or "docx 生成失败"
        return True, ""
    except Exception as e:                                  # noqa: BLE001
        return False, "%s: %s" % (type(e).__name__, e)
    finally:
        if os.path.isfile(tmp_md):
            try:
                os.remove(tmp_md)
            except OSError:
                pass


def progress(root: str) -> dict:
    """实时进度：从磁盘读，不依赖 Agent 内部状态（避免为了上报去改编排层）。

    轮次与工具调用次数取自 audit 链与 run.json：
    run.json 只在收尾写一次，链是每调用一条 —— 所以运行中「工具有几条」就是进度。
    """
    st = get_run()
    out = {k: st.get(k) for k in ("on", "case", "task", "err", "started", "finished",
                                  "ok", "reason")}
    out["tools"] = 0
    out["last"] = []
    out["report_bytes"] = 0
    d = safe_case(root, st.get("case") or "") if st.get("case") else None
    if d:
        recs = read_json(os.path.join(d, "audit.json")).get("records") or []
        out["tools"] = len(recs)
        out["last"] = [{"tool": r.get("tool"), "sum": r.get("result_summary") or ""}
                       for r in recs[-4:]]
        rp = os.path.join(d, "报告.md")
        if os.path.exists(rp):
            out["report_bytes"] = os.path.getsize(rp)
        rj = read_json(os.path.join(d, "run.json"))
        if isinstance(rj, dict) and rj:
            out["failure"] = {
                "kind": rj.get("failure_kind") or "",
                "gate_code": rj.get("submitted_code"),
                "gate_reason": rj.get("submitted_reason") or "",
                "reason": rj.get("reason") or "",
                "at": rj.get("at") or "",
            }
    return out


def start_job(root: str, task: str, allow_write: bool, allow_exec: bool,
              redact_mode: str, max_turns: int, case_id: str = "",
              target_pw: str = "") -> tuple[bool, str]:
    """起一轮应急响应（后台线程）。返回 (是否启动, 案例名或错误信息)。"""
    # 前置：模型必须已配置。没配置就报清楚怎么配，别让用户对着空白页猜
    try:
        import model_config as mc
    except Exception as e:                                  # noqa: BLE001
        return False, "配置层不可用：%s: %s" % (type(e).__name__, e)
    dcfg = cfg_dir()
    cfg = mc.load_cfg(dcfg)
    if not cfg:
        _kdesc = ("密钥以 0600 权限文件存放于服务器本地，不落数据库" if not mc.IS_WIN
                  else "密钥只走 DPAPI，不落明文")
        return False, ("还没配置模型 API —— 先在上面「模型配置」里填好并保存，或在命令行运行：\n"
                       "  irhunter.exe config set --provider <...> --model <...> --api-key <...>\n"
                       "（%s；配置目录 %s）" % (_kdesc, dcfg))

    cid = case_id.strip() or ("case-" + time.strftime("%Y%m%d-%H%M%S"))
    if not safe_case(root, cid):
        # 目录还不存在是正常的：先建
        cdir = os.path.join(root, cid)
        try:
            os.makedirs(cdir, exist_ok=True)
        except OSError as e:
            return False, "无法创建案件目录：%s" % e
        if not safe_case(root, cid):
            return False, "案件名不合法：%s" % cid
    cdir = safe_case(root, cid)
    # ★ v1.4.22：续查前把上一版报告归档成 报告-vN.md（有实质内容才归档，占位壳不占版本号）
    _rp = os.path.join(cdir, "报告.md")
    if os.path.isfile(_rp):
        try:
            with open(_rp, "r", encoding="utf-8", errors="replace") as _f:
                _md = _f.read()
        except OSError:
            _md = ""
        try:
            _chars = _report_state(_md)[1] if _md.strip() else 0
        except Exception:                                   # noqa: BLE001
            _chars = len(_md.strip())
        if _chars >= 200:
            _n = 1
            while os.path.exists(os.path.join(cdir, "报告-v%d.md" % _n)):
                _n += 1
            try:
                _shutil_copy(_rp, os.path.join(cdir, "报告-v%d.md" % _n))
            except Exception:                               # noqa: BLE001
                pass
    if not os.path.exists(os.path.join(cdir, "报告.md")):
        with open(os.path.join(cdir, "报告.md"), "w", encoding="utf-8", newline="\n") as f:
            f.write("# 应急响应报告（待填）\n")

    # ★ v1.4.18：已有运行或已有排队 ⇒ 本次进入队列（目录与占位先建好，案件列表立刻可见）
    if get_run()["on"] or RUN_QUEUE:
        with RLOCK:
            RUN_QUEUE.append({"root": root, "task": task, "allow_write": allow_write,
                              "allow_exec": allow_exec, "redact_mode": redact_mode,
                              "max_turns": max_turns, "case_id": cid, "target_pw": target_pw})
            for _i, _q in enumerate(RUN_QUEUE, 1):
                QUEUE_POS[_q["case_id"]] = _i
        return True, cid

    set_run(on=True, case=cid, task=task, err="", started=time.strftime("%Y-%m-%dT%H:%M:%S"),
            finished="", ok=None, reason="",
            turn=0, max_turns=max_turns, tool_calls=0, last_tool="",
            last_summary="", stage=-1, injects=0, heartbeat="")
    AGENT_REF["ref"] = None

    def _work() -> None:
        # ★ v1.4.17：目标机口令按「本次运行」内存注入，运行结束立刻还原；不写任何文件、不进审计
        _pw_prev = os.environ.get("IR_TARGET_PW")
        if target_pw:
            os.environ["IR_TARGET_PW"] = target_pw
        try:
            import ir_agent
            import ir_mcp_server as core
            import paths
            key = mc.load_key(dcfg)
            ag = ir_agent.Agent(paths.pkg_root(), cdir,
                                ir_agent.OpenAICompat(cfg, key),
                                core.Perms(allow_write, allow_exec), max_turns,
                                verbose=True, auto_approve=allow_write or allow_exec,
                                redact_mode=redact_mode)
            AGENT_REF["ref"] = ag          # 供 /api/run/inject 中途注入
            ag.status_cb = _run_status
            r = ag.run(task)
            set_run(on=False, finished=time.strftime("%Y-%m-%dT%H:%M:%S"),
                    ok=bool(r.get("ok")), reason=str(r.get("reason") or ""))
        except Exception as e:                              # noqa: BLE001 后台线程绝不能静默死掉
            set_run(on=False, finished=time.strftime("%Y-%m-%dT%H:%M:%S"),
                    ok=False, err="%s: %s" % (type(e).__name__, e))
        finally:
            if target_pw:
                if _pw_prev is None:
                    os.environ.pop("IR_TARGET_PW", None)
                else:
                    os.environ["IR_TARGET_PW"] = _pw_prev

    def _run_then_drain() -> None:
        try:
            _work()
        finally:
            _drain_queue()

    threading.Thread(target=_run_then_drain, daemon=True).start()
    return True, cid


def _drain_queue() -> None:
    """上一轮结束后立刻启动下一轮排队任务。"""
    if get_run()["on"]:
        return
    job = None
    with RLOCK:
        if RUN_QUEUE:
            job = RUN_QUEUE.pop(0)
            QUEUE_POS.clear()
            for _i, _q in enumerate(RUN_QUEUE, 1):
                QUEUE_POS[_q["case_id"]] = _i
    if not job:
        return
    try:
        start_job(**job)
    except Exception:                                       # noqa: BLE001
        pass


def _md_to_html(text: str) -> str:
    """极简 Markdown → HTML（零依赖、零外链）。

    只覆盖报告实际会用到的：标题 / 代码块 / 引用 / 无序列表 / 粗体 / 行内代码 / 表格 / 分隔线。
    不做完整 CommonMark —— 预览够用即可，别把标准库项目变成前端构建工程。
    ★ 先转义再替换，防 XSS（证据内容来自外部采集，不可信）。
    """
    import html
    lines = text.splitlines()
    out: list[str] = []
    in_code = False
    in_list = False
    in_table = False
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.strip().startswith("```"):
            if in_code:
                out.append("</code></pre>")
                in_code = False
            else:
                if in_list:
                    out.append("</ul>"); in_list = False
                out.append("<pre><code>")
                in_code = True
            i += 1
            continue
        if in_code:
            out.append(html.escape(ln))
            i += 1
            continue
        # 表格：| a | b |  +  |---|---|
        if ln.lstrip().startswith("|") and i + 1 < len(lines) and re.match(
                r"^\s*\|[\s:\-|]+\|\s*$", lines[i + 1]):
            if in_list:
                out.append("</ul>"); in_list = False
            head = [c.strip() for c in ln.strip().strip("|").split("|")]
            out.append("<table><thead><tr>" +
                       "".join("<th>%s</th>" % html.escape(c) for c in head) +
                       "</tr></thead><tbody>")
            i += 2
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                out.append("<tr>" + "".join("<td>%s</td>" % html.escape(c) for c in cells) + "</tr>")
                i += 1
            out.append("</tbody></table>")
            in_table = True
            continue
        in_table = False
        m = re.match(r"^(#{1,4})\s+(.*)$", ln)
        if m:
            if in_list:
                out.append("</ul>"); in_list = False
            lv = len(m.group(1))
            out.append("<h%d>%s</h%d>" % (lv, html.escape(m.group(2)), lv))
        elif re.match(r"^\s*[-*+]\s+", ln):
            if not in_list:
                out.append("<ul>"); in_list = True
            out.append("<li>%s</li>" % _md_inline(re.sub(r"^\s*[-*+]\s+", "", ln)))
        elif re.match(r"^\s*\d+\.\s+", ln):
            if not in_list:
                out.append("<ul>"); in_list = True
            out.append("<li>%s</li>" % _md_inline(re.sub(r"^\s*\d+\.\s+", "", ln)))
        elif ln.strip().startswith(">"):
            if in_list:
                out.append("</ul>"); in_list = False
            out.append("<blockquote>%s</blockquote>" %
                       _md_inline(ln.strip().lstrip(">").strip()))
        elif re.match(r"^\s*(---+|\*\*\*+|___+)\s*$", ln):
            if in_list:
                out.append("</ul>"); in_list = False
            out.append("<hr>")
        elif not ln.strip():
            if in_list:
                out.append("</ul>"); in_list = False
            out.append("")
        else:
            if in_list:
                out.append("</ul>"); in_list = False
            out.append("<p>%s</p>" % _md_inline(ln))
        i += 1
    if in_list:
        out.append("</ul>")
    if in_code:
        out.append("</code></pre>")
    return "\n".join(out)


def _md_inline(s: str) -> str:
    """行内标记：先转义，再识别 `code` 与 **bold**。"""
    import html
    s = html.escape(s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    return s


class Handler(BaseHTTPRequestHandler):
    server_version = "ir-hunter-ui/0.1"
    root = ""

    def log_message(self, fmt, *a):          # 静默：不要往 stdout 打访问日志
        pass

    # ── 鉴权层（ARCH-005 多用户 B 形态）─────────────────────────────
    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "127.0.0.1"

    def _session_user(self) -> dict | None:
        """从 Cookie 取会话 → {user, role}；无效/过期返回 None。auth off 恒 None。"""
        if not auth_layer.AUTH.enabled:
            return None
        cookies = {}
        for kv in self.headers.get("Cookie", "").split(";"):
            k, _, v = kv.strip().partition("=")
            if k:
                cookies[k] = v
        sid = cookies.get("irh_session")
        if not sid:
            return None
        rec = auth_layer.AUTH.get_session(sid)
        if not rec:
            return None
        self._session_sid = sid
        return rec

    def _set_session_cookie(self, sid: str, csrf: str = "") -> None:
        # T-01a：SameSite=Lax；irh_csrf 非 HttpOnly 供前端读作 CSRF 头值（同源 Cookie）
        self._pending_cookies = [
            "irh_session=%s; HttpOnly; SameSite=Lax; Path=/" % sid]
        if csrf:
            self._pending_cookies.append(
                "irh_csrf=%s; SameSite=Lax; Path=/" % csrf)

    def _clear_session_cookie(self) -> None:
        self._pending_cookies = [
            "irh_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
            "irh_csrf=; SameSite=Lax; Path=/; Max-Age=0"]

    def _auth_deny(self, code: int, msg: str) -> None:
        self._json({"error": msg}, code)

    def _require_user(self, u: dict | None) -> bool:
        """auth on 时未登录 → 401。返回 True=放行。"""
        if auth_layer.AUTH.enabled and not u:
            self._auth_deny(401, "未登录")
            return False
        return True

    def _check_csrf(self, u: dict | None) -> bool:
        """写操作 CSRF 校验（S3）。auth off 恒放行。
        T-01a：优先 X-IRH-CSRF 头（值取同源 Cookie irh_csrf）；兼容旧 X-CSRF-Token。
        """
        if not auth_layer.AUTH.enabled:
            return True
        sid = getattr(self, "_session_sid", "")
        # 头值：新 X-IRH-CSRF 优先，旧 X-CSRF-Token 兼容
        token = self.headers.get("X-IRH-CSRF") or self.headers.get("X-CSRF-Token") or ""
        # 同源 Cookie 里的 csrf（前端读 irh_csrf 放头；服务端据此校验，双保险）
        cookie_csrf = ""
        for kv in self.headers.get("Cookie", "").split(";"):
            k, _, v = kv.strip().partition("=")
            if k == "irh_csrf":
                cookie_csrf = v
        origin = self.headers.get("Origin") or ""
        host = self.headers.get("Host") or ""
        # 值必须匹配会话 csrf；若带 Cookie irh_csrf，还须与之一致（值取同源 Cookie）
        if not auth_layer.AUTH.check_csrf(sid, token, origin, host):
            self._auth_deny(403, "CSRF 校验失败")
            return False
        if cookie_csrf and cookie_csrf != token:
            self._auth_deny(403, "CSRF 校验失败")
            return False
        return True

    def _perm_deny(self) -> None:
        self._auth_deny(403, "权限不足")

    def _send(self, code: int, body: bytes, ctype: str, fname: str = "",
              xfo: str = "DENY") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if fname:
            # v1.5.19: 证据包导出给浏览器一个明确文件名
            from urllib.parse import quote as _q
            self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + _q(fname))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        # T-01a：安全响应头（零依赖，常量手写）
        self.send_header("X-Content-Type-Options", "nosniff")
        # ★ v1.5.25：预览抽屉用同源 iframe 加载 /api/preview；除预览外一律 DENY。
        self.send_header("X-Frame-Options", xfo)
        self.send_header("Referrer-Policy", "no-referrer")
        # 登录/登出需注入 Set-Cookie（在 send_response 之后，否则 BadStatusLine）
        pcs = getattr(self, "_pending_cookies", None)
        if pcs:
            for pc in pcs:
                self.send_header("Set-Cookie", pc)
            self._pending_cookies = None
        pc = getattr(self, "_pending_cookie", None)
        if pc:
            self.send_header("Set-Cookie", pc)
            self._pending_cookie = None
        # 额外响应头（如 Retry-After）：_send 内 send_response 之后注入
        ph = getattr(self, "_pending_headers", None)
        if ph:
            for k, v in ph.items():
                self.send_header(k, str(v))
            self._pending_headers = None
        self.end_headers()
        self.wfile.write(body)

    def _req_lang(self) -> str:
        """协商响应语言（i18n I2）：?lang= 覆盖 → Accept-Language → 默认 zh。

        结果缓存到 self._resp_lang，供 _json/_v1_err 统一按语言取文本。
        """
        lang = getattr(self, "_resp_lang", "")
        if lang:
            return lang
        q = parse_qs(urlparse(self.path).query)
        qlang = (q.get("lang") or [""])[0]
        lang = i18n_msg.negotiate(self.headers.get("Accept-Language", ""), qlang)
        self._resp_lang = lang
        return lang

    def _json(self, obj, code=200) -> None:
        # i18n I2：错误响应体里的 error 文本按协商语言翻译（结构不变）
        if isinstance(obj, dict):
            err = obj.get("error")
            if isinstance(err, str) and err:
                obj["error"] = i18n_msg.translate(err, self._req_lang())
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    # ── ARCH-006：第三方 API v1（统一信封 / Bearer key / 限流 / 审计）──
    _v1_rate_windows: dict = {}      # key_hash -> [timestamps]
    _v1_rate_lock = threading.Lock()
    V1_RATE_LIMIT = 60               # 次/分钟/key（Q-6）
    V1_RATE_WINDOW = 60              # 秒

    def _json_v1(self, data, code=200, meta_extra=None):
        """v1 成功信封 {ok,data,meta}。"""
        meta = {"request_id": getattr(self, "_v1_rid", "")}
        if meta_extra:
            meta.update(meta_extra)
        return self._json({"ok": True, "data": data, "meta": meta}, code)

    def _v1_err(self, code: int, errcode: str, message: str, details=None):
        """v1 失败信封 {ok:false, error:{code,message,details?}}。message 按语言翻译。"""
        err = {"code": errcode,
               "message": i18n_msg.translate(message, self._req_lang())}
        if details is not None:
            err["details"] = details
        return self._json({"ok": False, "error": err}, code)

    def _v1_rate_check(self, key_hash: str) -> tuple[bool, int]:
        """滑动窗口限流（Q-6）。返回 (ok, retry_after_seconds)。"""
        import time as _t
        now = _t.time()
        with self._v1_rate_lock:
            win = self._v1_rate_windows.setdefault(key_hash, [])
            win = [ts for ts in win if now - ts < self.V1_RATE_WINDOW]
            self._v1_rate_windows[key_hash] = win
            if len(win) >= self.V1_RATE_LIMIT:
                oldest = min(win) if win else now
                retry = max(1, int(self.V1_RATE_WINDOW - (now - oldest)) + 1)
                return False, retry
            win.append(now)
            return True, 0

    def _v1_auth(self) -> dict | None:
        """v1 鉴权：Bearer key → 校验 → 限流 → 绑定角色。失败已响应，返回 None。"""
        import re as _re
        auth = self.headers.get("Authorization") or ""
        m = _re.fullmatch(r"Bearer\s+(\S+)", auth.strip())
        if not m:
            self._v1_err(401, "unauthorized", "缺少 Bearer API Key")
            return None
        plain = m.group(1)
        rec, err = api_keys.STORE.validate(plain)
        if err or not rec:
            self._v1_err(401, "invalid_api_key", "API Key 无效/吊销/过期")
            return None
        # ── T-01a 第二批：来源网段白名单（真实对端 IP，不信任任何转发头）──
        if not api_keys.STORE.cidr_allows(rec, self._client_ip()):
            self._v1_err(403, "cidr_denied",
                         "该 API Key 不允许来自当前来源网段")
            return None
        ok, retry = self._v1_rate_check(rec["key_hash"])
        if not ok:
            self._pending_headers = {"Retry-After": str(retry)}
            self._send(429, json.dumps(
                {"ok": False,
                 "error": {"code": "rate_limited",
                           "message": i18n_msg.translate(
                               "请求过于频繁，请稍后再试", self._req_lang())}},
                ensure_ascii=False).encode("utf-8"),
                "application/json; charset=utf-8")
            return None
        api_keys.STORE.touch_last_used(rec["id"])
        rec["_scopes"] = api_keys.STORE.scopes_of(rec)
        self._v1_key = rec
        return rec

    def _v1_perm(self, perm: str) -> bool:
        """key 角色权限点校验（scopes 非空则再收窄）。"""
        rec = getattr(self, "_v1_key", None) or {}
        role = rec.get("role", "viewer")
        if not auth_layer.AUTH.role_has(role, perm):
            return False
        scopes = rec.get("_scopes", set())
        if scopes and perm not in scopes:
            return False
        return True

    def _v1_audit(self, action: str, target: str, status: int,
                  dur_ms: int = 0):
        """v1 调用审计（Q-7，who=key label）。"""
        rec = getattr(self, "_v1_key", None) or {}
        who = rec.get("label") or ("key_%d" % rec.get("id", 0))
        auth_layer.AUTH.audit(
            who, rec.get("role", "viewer"), "api.v1." + action, target,
            after={"path": self.path, "status": status, "duration_ms": dur_ms,
                   "ip": self._client_ip()},
            result="ok" if status < 400 else ("fail:%d" % status),
            ip=self._client_ip())

    def _v1_paginate(self, items: list, q) -> dict:
        """统一分页（§4）：返回 {items,total,page,page_size}。q 已含 page/page_size。"""
        try:
            page = max(1, int((q.get("page") or ["1"])[0]))
        except ValueError:
            page = 1
        try:
            page_size = max(1, min(100, int((q.get("page_size") or ["20"])[0])))
        except ValueError:
            page_size = 20
        total = len(items)
        start = (page - 1) * page_size
        return {"items": items[start:start + page_size], "total": total,
                "page": page, "page_size": page_size}

    def _preview(self, cdir: str, name: str, p: str):
        """产物在线预览：把 md / json / svg 渲染成可直接看的形式。

        ★ 只监听回环 + 路径牢已在调用处校验（_resolve_case_file）；这里只读不写。
        ★ markdown 用极简渲染（纯标准库）：不引外部 CDN —— 包内零外链是硬纪律。
        """
        import html
        if not p or not os.path.isfile(p):
            return self._send(404, b"not found", "text/plain")
        ext = os.path.splitext(name)[1].lower()
        try:
            with open(p, "rb") as f:
                raw = f.read()
        except OSError as e:
            return self._send(500, str(e).encode("utf-8"), "text/plain; charset=utf-8")

        if ext == ".svg":
            # 原样回 SVG，前端塞进 sandboxed iframe（禁脚本）
            return self._send(200, raw, "image/svg+xml; charset=utf-8",
                              xfo="SAMEORIGIN")

        if ext == ".json":
            try:
                obj = json.loads(raw.decode("utf-8"))
                pretty = json.dumps(obj, ensure_ascii=False, indent=2)
            except (ValueError, UnicodeDecodeError):
                pretty = raw.decode("utf-8", "replace")
            body = ("<pre class='j'>%s</pre>" % html.escape(pretty))
            return self._send(200, self._preview_page(name, body, "json"),
                              "text/html; charset=utf-8", xfo="SAMEORIGIN")

        if ext in (".md", ".markdown"):
            txt = raw.decode("utf-8", "replace")
            body = _md_to_html(txt)
            return self._send(200, self._preview_page(name, body, "md"),
                              "text/html; charset=utf-8", xfo="SAMEORIGIN")

        if ext == ".docx":
            body = ("<div class='note'>Word 文档需要下载后用 Office / WPS 打开。"
                    "本预览只支持 Markdown / JSON / SVG。</div>")
            return self._send(200, self._preview_page(name, body, "note"),
                              "text/html; charset=utf-8", xfo="SAMEORIGIN")

        return self._send(415, b"unsupported preview type", "text/plain")

    @staticmethod
    def _preview_page(title: str, body: str, kind: str) -> bytes:
        """零外链的预览壳：内联 CSS，正文已由调用方转义。"""
        css = (
            "body{margin:0;padding:26px 30px;background:#0f141c;color:#e7eef8;"
            "font:14px/1.75 -apple-system,'Segoe UI','Microsoft YaHei',sans-serif}"
            "h1,h2,h3,h4{color:#fff;line-height:1.35;margin:1.5em 0 .6em}"
            "h1{font-size:24px;border-bottom:1px solid #2a384c;padding-bottom:10px}"
            "h2{font-size:18px}h3{font-size:15px}"
            "p,li{color:#c7d3e4}li{margin:3px 0}"
            "code{font-family:Consolas,monospace;background:#1b2534;padding:1px 5px;"
            "border-radius:4px;color:#67e8f9;font-size:12.5px}"
            "pre{background:#121924;border:1px solid #1f2a3a;border-radius:10px;"
            "padding:14px 16px;overflow:auto;font:12.5px/1.6 Consolas,monospace;"
            "color:#c7d3e4;white-space:pre-wrap;word-break:break-word}"
            "pre.j{color:#a5d6ff}"
            "blockquote{border-left:3px solid #22d3ee;margin:10px 0;padding:4px 14px;"
            "color:#93a3ba;background:#121924}"
            "table{border-collapse:collapse;width:100%;margin:12px 0}"
            "th,td{border:1px solid #2a384c;padding:7px 10px;text-align:left;color:#c7d3e4}"
            "th{background:#1b2534;color:#fff}"
            "hr{border:0;border-top:1px solid #2a384c;margin:20px 0}"
            "a{color:#22d3ee}"
            ".note{background:#1b2534;border:1px solid #2a384c;border-radius:10px;padding:14px}"
        )
        head = ("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>"
                "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                "<title>%s · 预览</title><style>%s</style></head><body>"
                % (html.escape(title), css))
        return (head + body + "</body></html>").encode("utf-8")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        # ── ARCH-006：第三方 API v1（Bearer key，独立鉴权链，先于 session 中间件）──
        if u.path.startswith("/api/v1/"):
            import uuid
            self._v1_rid = uuid.uuid4().hex[:12]
            return self._handle_v1_get(u, q)
        # ── 登录图形验证码（v1.5.59；公开端点，未登录也能取；一次性内存态）──
        if u.path == "/api/auth/captcha":
            if not auth_layer.AUTH.enabled:
                return self._json({"ok": False, "error": "鉴权未开启（--auth off）"}, 400)
            return self._json({"ok": True, **auth_layer.AUTH.issue_captcha()})

        # ── 鉴权中间件（ARCH-005）：auth on 时，/api/* 需登录；静态壳可读 ──
        # ★ P1 修复（/file、/preview 403）：这两个别名无 /api/ 前缀但读案件数据，
        #   必须纳入同一套 session 中间件，否则 _auth_user=None → _auth_case 误判 403。
        if auth_layer.AUTH.enabled and (u.path.startswith("/api/")
                                        or u.path in ("/file", "/preview")):
            usr = self._session_user()
            if not self._require_user(usr):
                return
            # 已登录，后续路由按需做权限点/ACL 校验
            self._auth_user = usr
        elif (u.path.startswith("/api/") or u.path in ("/file", "/preview")):
            self._auth_user = None
        # ── 公开健康检查（容器 HEALTHCHECK）：不需登录/不需 key；体不含路径/用户名/案件 ──
        if u.path == "/healthz":
            _ver, _src = current_version_info()
            return self._send(200,
                              json.dumps({"ok": True, "version": _ver,
                                          "pid": os.getpid()},
                                         ensure_ascii=False).encode("utf-8"),
                              "application/json; charset=utf-8")
        if u.path in ("/", "/index.html"):
            try:
                with open(UI_FILE, "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            except OSError:
                return self._send(500, b"ui.html missing", "text/plain; charset=utf-8")

        # ── 告警模块（v1.5）：列表 + 原文 ────────────────────────
        # 单容器阶段直接读 alert_store.STORE（与告警服务同进程）；
        # 拆容器后这里改调 alert 服务的内部接口，路径与响应保持不变。
        if u.path == "/api/alerts":
            if auth_layer.AUTH.enabled:
                usr = self._session_user()
                if not self._require_user(usr):
                    return
            st = (q.get("status") or ["all"])[0]
            src = (q.get("source") or [""])[0]
            try:
                page = max(1, int((q.get("page") or ["1"])[0]))
                size = min(100, max(1, int((q.get("page_size") or ["20"])[0])))
            except ValueError:
                page, size = 1, 20
            rows, total = alert_store.STORE.list_alerts(
                status=st, source=src, limit=size, offset=(page - 1) * size)
            items = []
            for r in rows:
                cid = r.get("case_id") or ""
                meta = case_alert_meta(self.root, cid) if cid else {}
                items.append({
                    "alert_id": r.get("alert_id"),
                    "source": r.get("source"),
                    "case_id": cid,
                    "merged_into": r.get("merged_into"),
                    "status": r.get("status"),
                    "ingested_by": r.get("ingested_by"),
                    "created_at": r.get("created_at"),
                    "asset_fp": r.get("asset_fp"),
                    "rule_fp": r.get("rule_fp"),
                    "title": (meta or {}).get("title", ""),
                    "severity": (meta or {}).get("severity", ""),
                })
            return self._json({"ok": True,
                               "data": {"items": items, "total": total,
                                        "page": page, "page_size": size},
                               "sources": alert_store.STORE.sources()})

        m_alert_raw = re.fullmatch(r"/api/alerts/([^/]+)/raw", u.path)
        if m_alert_raw:
            if auth_layer.AUTH.enabled:
                usr = self._session_user()
                if not self._require_user(usr):
                    return
            aid = m_alert_raw.group(1)
            rec = alert_store.STORE.find_by_alert_id(aid)
            if not rec:
                return self._json({"ok": False, "error": "告警不存在"}, 404)
            cid = rec.get("case_id") or ""
            d = safe_case(self.root, cid)
            fp = os.path.join(d, "inbound", "%s.json" % aid) if d else ""
            if not (fp and os.path.isfile(fp)):
                return self._json({"ok": False, "error": "告警原文不存在"}, 404)
            try:
                raw = read_json(fp)
            except (OSError, ValueError) as e:
                return self._json({"ok": False, "error": "原文读取失败：%s" % e}, 500)
            return self._json({"ok": True, "data": raw, "case_id": cid})

        if u.path == "/api/suppressions":
            if auth_layer.AUTH.enabled:
                usr = self._session_user()
                if not self._require_user(usr):
                    return
            items = alert_store.STORE.list_suppressions()
            return self._json({"ok": True,
                               "data": {"items": items, "total": len(items)}})

        if u.path == "/api/cases":
            cases = list_cases(self.root)
            # ARCH-005：auth on 时按 ACL 过滤（只回可见案件，§4.1）
            if auth_layer.AUTH.enabled:
                usr = getattr(self, "_auth_user", None)
                if usr:
                    cases = [c for c in cases if auth_layer.AUTH.can_view(
                        c.get("id", ""), usr.get("user", ""), usr.get("role", ""))]
            return self._json({"cases": cases, "running": get_run()["on"]})

        if u.path == "/api/config":
            return self._json(config_view())

        # ★ 2026-12-13 运行态：前端运行条每 2s 轮询它
        if u.path == "/api/run":
            st = get_run()
            st["now"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            return self._json(st)

        if u.path == "/api/version":
            v, vsrc = current_version_info()
            # ★ 版本号单一来源：v 由 current_version_info() 统一读取并规范化
            #   （release/VERSION 或包内 VERSION），本处不做任何手工拼接。
            bind_host = getattr(Handler, "bind_host", "127.0.0.1")
            bind_scheme = getattr(Handler, "bind_scheme", "http")
            loopback = bind_host in ("127.0.0.1", "localhost", "::1")
            shared = not loopback
            listen = ("只监听 %s" % bind_host) if loopback else \
                ("监听 %s（非回环）" % bind_host)
            return self._json({
                "version": v,
                "version_source": vsrc,
                # display 由 version 派生：只加 v 前缀，非回环才追加「 · 内网共享」
                "display": ("v%s" % v) + (" · 内网共享" if shared else ""),
                # ★ 给前端一个明确布尔，免去用正则嗅探 listen 文案（旧做法脆弱）
                "shared": shared,
                "name": PRODUCT_NAME,
                "listen": listen,
                "scheme": bind_scheme,
                "bind_host": bind_host,
                "lang": self._req_lang(),
                "supported_langs": i18n_msg.supported_langs(),
            })

        # ── API 文档 Word 导出（用户要求网页直接生成离线 Word）──
        if u.path == "/api/api_doc.docx":
            if auth_layer.AUTH.enabled:
                usr = self._session_user()
                if not self._require_user(usr):
                    return
            fp = os.path.join(self.root, ".api_doc_%s.docx" % int(time.time()))
            ok, err = api_doc_to_docx(self._v1_openapi(), fp)
            if not ok:
                return self._json({"ok": False, "error": err}, 500)
            with open(fp, "rb") as f:
                body = f.read()
            try:
                os.remove(fp)
            except OSError:
                pass
            return self._send(200, body,
                              "application/vnd.openxmlformats-officedocument."
                              "wordprocessingml.document")

        # ── 网页端 API Key 管理（用户要求网页直接生成，不走命令行）──
        # 不走 v1 Bearer 链（避免循环）：auth off 本地放行；auth on 仅 admin 会话。
        if u.path == "/api/keys":
            if auth_layer.AUTH.enabled:
                usr = getattr(self, "_auth_user", None)
                if not usr or not auth_layer.AUTH.can_manage_users(usr.get("role", "")):
                    return self._json({"ok": False, "error": "权限不足"}, 403)
            keys = api_keys.STORE.list_keys()
            # ── T-01a 第二批：非回环部署且某 key 未配网段白名单 → 显式告警（不自动改数据）──
            bind_host = getattr(Handler, "bind_host", "127.0.0.1") or "127.0.0.1"
            non_loopback = bind_host not in ("127.0.0.1", "localhost", "::1")
            warnings = []
            if non_loopback:
                for k in keys:
                    if not k.get("revoked_at") and not (k.get("allowed_cidrs") or []):
                        warnings.append(
                            "key #%s「%s」未配置网段白名单（allowed_cidrs 为空），"
                            "任何来源 IP 均可使用；建议在非回环部署下限制来源网段。"
                            % (k.get("id"), k.get("label") or "未命名"))
            return self._json({"ok": True, "keys": keys, "count": len(keys),
                               "warnings": warnings})

        # ── ARCH-005 鉴权相关 GET（auth off 时也提供，供前端探测开关）──
        if u.path == "/api/auth/me":
            if not auth_layer.AUTH.enabled:
                return self._json({"auth_enabled": False})
            usr = getattr(self, "_auth_user", None)
            if not usr:
                return self._json({"auth_enabled": True, "error": "未登录"}, 401)
            role = usr.get("role", "")
            _enabled_n = len([x for x in auth_layer.AUTH.store.list_users()
                              if not x.get("disabled")])
            return self._json({
                "auth_enabled": True,
                "username": usr.get("user"),
                "role": role,
                "role_label": auth_layer.ROLE_LABEL.get(role, role),
                "perms": sorted(auth_layer.AUTH.perms_of(role)),
                "user_count": _enabled_n,
            })

        # ★ /api/users 是 /api/auth/users 的只读别名：两者同源同逻辑，避免调用方
        #   因少写 auth 段拿到 404 而误判「接口不可用 / 环境缺数据库」（docs/19 §一）。
        #   写操作（创建/改角色/禁用）仍只走 POST /api/auth/users，不扩大写面。
        if u.path in ("/api/auth/users", "/api/users"):
            if not auth_layer.AUTH.enabled:
                # 单机模式：显式声明未启用鉴权 + 空列表，调用方可直接显示
                # 「单机模式（未启用鉴权）」，不必按错误处理。
                return self._json({"ok": True, "auth_enabled": False,
                                   "mode": "standalone", "users": []})
            usr = getattr(self, "_auth_user", None)
            if not usr or not auth_layer.AUTH.can_manage_users(usr.get("role", "")):
                return self._json({"ok": False, "error": "权限不足"}, 403)
            users = []
            for uu in auth_layer.AUTH.store.list_users():
                users.append({
                    "username": uu.get("username"),
                    "role": uu.get("role"),
                    "role_label": auth_layer.ROLE_LABEL.get(uu.get("role"), uu.get("role")),
                    "disabled": uu.get("disabled", False),
                    "created_at": uu.get("created_at"),
                    "last_login": uu.get("last_login"),
                })
            return self._json({"ok": True, "auth_enabled": True,
                               "mode": "team", "users": users})

        if u.path in ("/api/auth/audit", "/api/auth/audit/verify"):
            if not auth_layer.AUTH.enabled:
                return self._json({"auth_enabled": False})
            usr = getattr(self, "_auth_user", None)
            if not usr or not auth_layer.AUTH.can_view_audit(usr.get("role", "")):
                return self._json({"error": "权限不足"}, 403)
            if u.path.endswith("/verify"):
                return self._json(auth_layer.AUTH.verify_audit())
            try:
                lim = int((q.get("limit") or ["100"])[0])
            except ValueError:
                lim = 100
            rows = auth_layer.AUTH.read_audit(lim)
            return self._json({"audit": rows, "count": len(rows)})

        # ── 任务/待办（sqlite3 持久化，用户要求数据库）──────────────
        if u.path == "/api/tasks/summary":
            return self._json(task_store.STORE.summary())

        if u.path == "/api/tasks":
            usr = getattr(self, "_auth_user", None)
            if auth_layer.AUTH.enabled and not usr:
                return self._auth_deny(401, "未登录")
            rows = task_store.STORE.list_tasks(
                assignee=(q.get("assignee") or [None])[0],
                status=(q.get("status") or [None])[0],
                case_id=(q.get("case_id") or [None])[0])
            return self._json({"tasks": rows, "count": len(rows)})

        if u.path == "/api/progress":
            return self._json(progress(self.root))

        if u.path == "/api/case":
            cid = (q.get("id") or [""])[0]
            d = self._auth_case(cid)     # ACL 查看校验（auth off 恒放行）
            if not d:
                return
            _det = case_detail(self.root, cid)
            if auth_layer.AUTH.enabled and isinstance(_det, dict):
                # v1.5.44：把案件 ACL 带给前端（成员卡/管理成员用）
                _det["acl"] = auth_layer.AUTH.store.get_case_acl(cid) or {}
            return self._json(_det, 200)

        # ── v1.5.43 多人协作②：高危执行「第二人审批」列表 ────────────────
        if u.path == "/api/approvals":
            if not auth_layer.AUTH.enabled:
                return self._json({"ok": True, "items": [], "auth_enabled": False})
            cid = (q.get("id") or [""])[0]
            if not cid:
                return self._json({"ok": False, "error": "缺少案件 id"}, 400)
            if not self._auth_case(cid):
                return
            return self._json({"ok": True, "items": ir_approvals.list_for(
                auth_layer.AUTH.auth_dir, cid)})

        # ── v1.5.44 多人协作③：评论里 @我 的提醒（扫 cases/*/out/comments.json）──
        if u.path == "/api/mentions":
            if not auth_layer.AUTH.enabled:
                return self._json({"ok": True, "items": []})
            usr = getattr(self, "_auth_user", None) or {}
            me = usr.get("user", "")
            role = usr.get("role", "")
            out = []
            try:
                for _nm in os.listdir(self.root):
                    _d = safe_case(self.root, _nm)
                    if not _d:
                        continue
                    if not auth_layer.AUTH.can_view(_nm, me, role):
                        continue
                    for _c in _load_mod(_d, "comments"):
                        _t = str(_c.get("text") or "")
                        if _mentioned(_t, me) and str(_c.get("author") or "") != me:
                            out.append({"case_id": _nm, "id": _c.get("id"),
                                        "author": _c.get("author") or "",
                                        "text": _t[:200], "at": _c.get("at") or ""})
            except OSError:
                pass
            out.sort(key=lambda x: x.get("at") or "", reverse=True)
            return self._json({"ok": True, "items": out[:50],
                               "read_ts": _mentions_read_ts(me)})

        # ── v1.5.45：成员管理弹层的候选用户（admin 或案件 ACL owner 可看）──
        if u.path == "/api/case_members/candidates":
            if not auth_layer.AUTH.enabled:
                return self._json({"ok": True, "users": []})
            cid = (q.get("id") or [""])[0]
            usr = getattr(self, "_auth_user", None) or {}
            role = usr.get("role", "")
            if not usr:
                self._perm_deny()
                return
            if role != "admin" and auth_layer.AUTH._acl_level(
                    cid, usr.get("user", ""), role) < 3:
                self._perm_deny()
                return
            _us = []
            for _u in auth_layer.AUTH.store.list_users():
                if _u.get("disabled"):
                    continue
                _us.append({"username": _u.get("username"), "role": _u.get("role"),
                            "role_label": auth_layer.ROLE_LABEL.get(_u.get("role"), _u.get("role"))})
            _a = dict(auth_layer.AUTH.store.get_case_acl(cid) or {})
            return self._json({"ok": True, "users": _us,
                               "owner": _a.get("owner") or "",
                               "members": _a.get("members") or [],
                               "viewers": _a.get("viewers") or []})

        if u.path == "/api/targets":
            return self._json({"items": [public_target(x) for x in load_targets()]})

        if u.path == "/api/target":
            # ★ 只回答「有没有配置」，绝不返回口令值本身
            return self._json({
                "pw_configured": bool(os.environ.get("IR_TARGET_PW")),
                "tools_remote": bool(os.environ.get("IR_TOOLS_URL")),
            })

        if u.path == "/api/report":
            cid = (q.get("id") or [""])[0]
            if not self._auth_case(cid):
                return
            return self._json(report_detail(self.root, cid))

        # ── F-05 报告模板列表 ─────────────────────────────────────
        if u.path == "/api/report_templates":
            return self._json({"templates": REPORT_TEMPLATES})

        # ── 审计数据化（分页+筛选；auth on 仅 admin/auditor，auth off 本地）──
        if u.path in ("/api/audit", "/api/audit/export"):
            usr = getattr(self, "_auth_user", None)
            if auth_layer.AUTH.enabled:
                if not usr or not auth_layer.AUTH.can_view_audit(usr.get("role", "")):
                    return self._json({"error": "权限不足"}, 403)
            all_rows = auth_layer.AUTH.read_audit()
            act = (q.get("action") or [None])[0]
            user = (q.get("user") or [None])[0]
            if act:
                all_rows = [r for r in all_rows if r.get("action") == act]
            if user:
                all_rows = [r for r in all_rows if r.get("who") == user]
            if u.path == "/api/audit/export":
                fmt = (q.get("format") or ["csv"])[0]
                if fmt == "json":
                    body = json.dumps({"audit": all_rows},
                                      ensure_ascii=False).encode("utf-8")
                    return self._send(200, body, "application/json; charset=utf-8")
                # CSV（UTF-8 BOM 防 Excel 乱码）
                import io
                buf = io.StringIO()
                buf.write("\ufeff")
                # ★ auth_layer.AUTH.audit 记录字段为 ts（非 when）
                cols = ("who", "ts", "action", "target", "before", "after", "result")
                buf.write(",".join(cols) + "\n")
                for r in all_rows:
                    row = []
                    for c in cols:
                        v = r.get(c)
                        if isinstance(v, (dict, list)):
                            v = json.dumps(v, ensure_ascii=False)
                        v = "" if v is None else str(v)
                        row.append('"%s"' % v.replace('"', '""'))
                    buf.write(",".join(row) + "\n")
                return self._send(200, buf.getvalue().encode("utf-8"),
                                  "text/csv; charset=utf-8")
            try:
                limit = max(1, min(500, int((q.get("limit") or ["100"])[0])))
            except ValueError:
                limit = 100
            try:
                offset = max(0, int((q.get("offset") or ["0"])[0]))
            except ValueError:
                offset = 0
            page_rows = all_rows[offset:offset + limit]
            return self._json({"audit": page_rows, "count": len(page_rows),
                               "total": len(all_rows), "offset": offset, "limit": limit})

        # ── P1 状态流 + 模块化案例（查询）──────────────────────────────
        if u.path == "/api/case_state":
            cid = (q.get("id") or [""])[0]
            d = self._auth_case(cid)
            if not d:
                return
            return self._json(load_state(d))

        if u.path in ("/api/evidences", "/api/iocs", "/api/comments"):
            cid = (q.get("id") or [""])[0]
            d = self._auth_case(cid)
            if not d:
                return
            kind = {"evidences": "evidences", "iocs": "iocs", "comments": "comments"}[u.path[5:]]
            return self._json({"id": cid, "kind": kind, "items": list_mod(d, kind)})

        if u.path == "/api/report_versions":
            cid = (q.get("id") or [""])[0]
            d = self._auth_case(cid)
            if not d:
                return
            return self._json(report_versions(d), 200)

        if u.path == "/api/report_diff":
            cid = (q.get("id") or [""])[0]
            d = self._auth_case(cid)
            if not d:
                return
            a = (q.get("a") or [""])[0]
            b = (q.get("b") or [""])[0]
            if not a or not b:
                return self._json({"ok": False, "error": "需要 a 与 b 两个文件名"}, 400)
            res = report_diff(d, a, b)
            return self._json(res, 200 if res.get("ok") else 404)

        if u.path == "/api/case_export":
            cid = (q.get("id") or [""])[0]
            d = self._auth_case(cid)
            if not d:
                return
            try:
                blob = case_export_zip(d)
            except Exception as e:                          # noqa: BLE001
                return self._json({"ok": False, "error": "导出失败：%s" % e}, 500)
            return self._send(200, blob, "application/zip",
                              fname="irhunter-%s-evidence.zip" % (cid or "case"))

        if u.path in ("/file", "/api/file", "/preview", "/api/preview"):
            cid = (q.get("id") or [""])[0]
            name = (q.get("name") or [""])[0]
            d = self._auth_case(cid)
            if not d:
                return self._send(404, b"not found", "text/plain")
            # DEFECT-00X：允许白名单内单层子目录（out/），其余一律 404（路径牢）
            p = _resolve_case_file(d, name)
            if p is None:
                return self._send(404, b"not found", "text/plain")
            if u.path in ("/preview", "/api/preview"):
                return self._preview(d, name, p)
            ctype = ("application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                     if p.endswith(".docx") else
                     "image/svg+xml" if p.endswith(".svg") else
                     "text/markdown; charset=utf-8" if p.endswith(".md") else
                     "application/json; charset=utf-8" if p.endswith(".json") else
                     "application/octet-stream")
            with open(p, "rb") as f:
                return self._send(200, f.read(), ctype)

        return self._send(404, b"not found", "text/plain; charset=utf-8")

    # ── ARCH-006：v1 GET 路由 ──────────────────────────────────────
    def _handle_v1_get(self, u, q):
        path = u.path
        # 无需 key 的端点：openapi.json（文档公开，但不暴露数据）
        if path == "/api/v1/openapi.json":
            return self._json_v1(self._v1_openapi(), meta_extra={"paths": len(self._v1_openapi()["paths"])})
        # 其余全部需 Bearer key
        rec = self._v1_auth()
        if not rec:
            return

        # ── API 文档 Word 导出（权限同查看文档）──
        if path == "/api/v1/openapi.docx":
            if not self._v1_perm("view"):
                return self._v1_err(403, "forbidden", "无查看权限")
            fp = os.path.join(self.root, ".api_doc_%s.docx" % int(time.time()))
            ok, err = api_doc_to_docx(self._v1_openapi(), fp)
            if not ok:
                return self._v1_err(500, "internal_error", err)
            with open(fp, "rb") as f:
                body = f.read()
            try:
                os.remove(fp)
            except OSError:
                pass
            return self._send(200, body,
                              "application/vnd.openxmlformats-officedocument.wordprocessingml.document")

        # ── key 管理（admin）──
        if path == "/api/v1/keys":
            if not self._v1_perm("user_manage"):
                return self._v1_err(403, "forbidden", "需要 admin 权限")
            return self._json_v1({"keys": api_keys.STORE.list_keys(),
                                  "count": len(api_keys.STORE.list_keys())})

        # ── 版本 ──
        if path == "/api/v1/version":
            return self._json_v1({"version": current_version(),
                                  "name": PRODUCT_NAME})

        # ── 案件列表（分页/过滤/排序）──
        if path == "/api/v1/cases":
            role = rec.get("role", "viewer")
            if role == "ingest":
                # ingest：只列自己投递的案件（设计 §5），不走 view 权限
                own = self._v1_ingested_case_ids(
                    rec.get("label") or ("key_%d" % rec.get("id", 0)))
                cases = [c for c in list_cases(self.root)
                         if c.get("id", "") in own]
            else:
                if not self._v1_perm("view"):
                    return self._v1_err(403, "forbidden", "无查看权限")
                cases = list_cases(self.root)
                # ACL 过滤（key 角色，username=''；admin 恒 True）
                cases = [c for c in cases if auth_layer.AUTH.can_view(
                    c.get("id", ""), "", role)]
            # 过滤 state
            state = (q.get("state") or [None])[0]
            if state:
                cases = [c for c in cases if c.get("state") == state]
            # 关键字 q（title/task/id）
            kw = (q.get("q") or [None])[0]
            if kw:
                kwl = kw.lower()
                cases = [c for c in cases if kwl in (c.get("id", "") + c.get("task", "")).lower()]
            # 排序（白名单 id/state/ok/at）
            sort = (q.get("sort") or ["id"])[0]
            order = (q.get("order") or ["desc"])[0]
            if sort not in ("id", "state", "ok", "at"):
                sort = "id"
            cases = sorted(cases, key=lambda c: str(c.get(sort, "")),
                           reverse=(order == "desc"))
            # 摘要条数
            for c in cases:
                d = safe_case(self.root, c.get("id", ""))
                if d:
                    c["evidence_count"] = len(list_mod(d, "evidences"))
                    c["ioc_count"] = len(list_mod(d, "iocs"))
            data = self._v1_paginate(cases, q)
            return self._json_v1(data)

        # ── 单案详情 ──
        m = re.fullmatch(r"/api/v1/cases/([^/]+)", path)
        if m:
            cid = m.group(1)
            d = self._v1_case_acl(cid)
            if not d:
                return
            det = case_detail(self.root, cid) or {}
            try:
                _md = _report_md_data(d, cid) or {}
            except Exception:
                _md = {}
            det["iocs"] = _md.get("iocs", [])
            det["claims"] = _md.get("claims", [])
            return self._json_v1(det)

        # ── 证据链（分页）──
        m = re.fullmatch(r"/api/v1/cases/([^/]+)/audit", path)
        if m:
            cid = m.group(1)
            d = self._v1_case_acl(cid)
            if not d:
                return
            audit = read_json(os.path.join(d, "audit.json")).get("records") or []
            # 排序：seq 升序
            audit = sorted(audit, key=lambda x: x.get("seq", 0))
            data = self._v1_paginate(audit, q)
            return self._json_v1(data)

        # ── 证据/IOC/评论 ──
        m = re.fullmatch(r"/api/v1/cases/([^/]+)/(evidences|iocs|comments)", path)
        if m:
            cid, kind = m.group(1), m.group(2)
            d = self._v1_case_acl(cid)
            if not d:
                return
            items = list_mod(d, kind)
            return self._json_v1({"items": items, "total": len(items)})

        # ── 报告 ──
        m = re.fullmatch(r"/api/v1/cases/([^/]+)/report", path)
        if m:
            cid = m.group(1)
            d = self._v1_case_acl(cid)
            if not d:
                return
            rep = report_detail(self.root, cid)
            return self._json_v1(rep)

        # ── 状态 ──
        m = re.fullmatch(r"/api/v1/cases/([^/]+)/state", path)
        if m:
            cid = m.group(1)
            d = self._v1_case_acl(cid)
            if not d:
                return
            return self._json_v1(load_state(d))

        # ── 任务列表 ──
        if path == "/api/v1/tasks":
            rows = task_store.STORE.list_tasks(
                assignee=(q.get("assignee") or [None])[0],
                status=(q.get("status") or [None])[0],
                case_id=(q.get("case_id") or [None])[0])
            data = self._v1_paginate(rows, q)
            return self._json_v1(data)

        if path == "/api/v1/tasks/summary":
            return self._json_v1(task_store.STORE.summary())

        # ── 进度 ──
        if path == "/api/v1/progress":
            return self._json_v1(progress(self.root))

        # ── F-05 报告模板（v1）──
        if path == "/api/v1/report_templates":
            if not self._v1_perm("view"):
                return self._v1_err(403, "forbidden", "无查看权限")
            return self._json_v1({"templates": REPORT_TEMPLATES})

        # ── 审计（admin/auditor）──
        if path in ("/api/v1/auth/audit", "/api/v1/auth/audit/verify"):
            if not self._v1_perm("audit_view"):
                return self._v1_err(403, "forbidden", "无审计权限")
            if path.endswith("/verify"):
                return self._json_v1(auth_layer.AUTH.verify_audit())
            try:
                lim = min(1000, max(1, int((q.get("limit") or ["100"])[0])))
            except ValueError:
                lim = 100
            rows = auth_layer.AUTH.read_audit(lim)
            data = self._v1_paginate(rows, q)
            return self._json_v1(data)

        return self._v1_err(404, "not_found", "接口不存在")

    def _v1_ingested_case_ids(self, key_label: str) -> set:
        """ingest 角色可见案件集合：按案件目录 alert.json 的 ingested_by 判定。

        不再查 alerts 表——那张表已随告警域拆到独立库（由 alert 服务拥有）。
        """
        out = set()
        if not key_label or not os.path.isdir(self.root):
            return out
        for name in os.listdir(self.root):
            if name.startswith("."):
                continue
            if case_alert_meta(self.root, name).get("ingested_by") == key_label:
                out.add(name)
        return out

    def _v1_case_acl(self, cid: str):
        """v1 案件 ACL 校验（T4：越权返回 case_not_in_acl 而非 404）。

        ingest 角色：只能读自己投递产生的案件（alert_store 归属判定），
        不能读全量案件——见设计 §5。
        """
        d = safe_case(self.root, cid)
        if not d:
            self._v1_err(404, "case_not_found", "案件不存在")
            return None
        rec = getattr(self, "_v1_key", None) or {}
        role = rec.get("role", "viewer")
        if role == "ingest":
            # ingest：只读自己投的案件
            key_label = rec.get("label") or ("key_%d" % rec.get("id", 0))
            if case_alert_meta(self.root, cid).get("ingested_by") != key_label:
                self._v1_err(403, "case_not_in_acl", "案件不在访问范围")
                return None
            return d
        if not auth_layer.AUTH.can_view(cid, "", role):
            self._v1_err(403, "case_not_in_acl", "案件不在访问范围")
            return None
        return d

    def _v1_openapi(self) -> dict:
        """标准库手写 OpenAPI 3.0（A5，零第三方）。"""
        return {
            "openapi": "3.0.3",
            "info": {
                "title": "猎影 IR-Hunter 第三方 API",
                "version": current_version(),
                "description": "第三方可调用 API v1。鉴权：Authorization: Bearer <api_key>。",
            },
            "servers": [{"url": "http://127.0.0.1:8765"}],
            "components": {
                "securitySchemes": {
                    "bearerAuth": {"type": "http", "scheme": "bearer"}}},
            "security": [{"bearerAuth": []}],
            "paths": {
                "/api/v1/cases": {"get": {"summary": "案件列表（分页）",
                                          "parameters": [
                                              {"name": "page", "in": "query", "schema": {"type": "integer"}},
                                              {"name": "page_size", "in": "query", "schema": {"type": "integer"}},
                                              {"name": "state", "in": "query", "schema": {"type": "string"}},
                                              {"name": "q", "in": "query", "schema": {"type": "string"}}]}},
                "/api/v1/cases/{id}": {"get": {"summary": "单案详情",
                                               "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}]}},
                "/api/v1/cases/{id}/audit": {"get": {"summary": "证据链（分页）"}},
                "/api/v1/cases/{id}/evidences": {"get": {"summary": "证据列表"}},
                "/api/v1/cases/{id}/iocs": {"get": {"summary": "IOC 列表"}},
                "/api/v1/cases/{id}/comments": {"get": {"summary": "评论列表"}},
                "/api/v1/cases/{id}/report": {"get": {"summary": "报告全文"}},
                "/api/v1/cases/{id}/state": {"get": {"summary": "案件状态"}},
                "/api/v1/tasks": {"get": {"summary": "任务列表（分页）"}},
                "/api/v1/tasks/summary": {"get": {"summary": "任务计数"}},
                "/api/v1/keys": {"get": {"summary": "列出 API Keys（admin）"},
                                 "post": {"summary": "创建 API Key（返回明文一次）"}},
                "/api/v1/auth/audit": {"get": {"summary": "审计记录（admin/auditor）"}},
                # ★ 补登：该端点早已在 _handle_v1_get 实现（L2069），但 openapi 漏登记，
                #   第三方按文档调用时会以为不存在（2026-12-12 实测缺口）。
                "/api/v1/auth/audit/verify": {
                    "get": {"summary": "审计哈希链完整性校验（admin/auditor）"}},
                "/api/v1/report_templates": {"get": {"summary": "报告模板列表"}},
                "/api/v1/alerts": {"post": {
                    "summary": "SOAR 告警接入（幂等 + 事件化归并，ingest 角色）",
                    "description": ("按 (source, alert_id) 幂等去重；同 asset 指纹 + "
                                    "同 rule 指纹在 24h 内重复告警归并到同一主案件，"
                                    "响应 merged_into 为 null 表示新建案件、"
                                    "非 null 表示已并入该案件（不新建目录）")}},
                "/api/v1/report/generate": {"post": {"summary": "生成报告（md/docx）"}},
                "/api/v1/version": {"get": {"summary": "版本"}},
                "/api/v1/progress": {"get": {"summary": "运行进度"}},
                "/api/v1/openapi.json": {"get": {"summary": "OpenAPI 文档"}},
                "/api/v1/openapi.docx": {"get": {"summary": "OpenAPI 文档（Word 导出）"}},
            },
        }

    def _handle_alert_ignore(self, alert_id: str):
        """POST /api/alerts/<alert_id>/ignore：标记告警为「已忽略」（幂等）。"""
        if auth_layer.AUTH.enabled:
            usr = self._session_user()
            if not self._require_user(usr):
                return
            self._auth_user = usr
            if not self._check_csrf(usr):
                return
        else:
            self._auth_user = None
        rec = alert_store.STORE.find_by_alert_id(alert_id)
        if not rec:
            return self._json({"ok": False, "error": "告警不存在"}, 404)
        try:
            alert_store.STORE.set_status(alert_id, "ignored")
        except Exception as e:  # 库不可用/方言差异：明确 500，不假装成功
            return self._json({"ok": False, "error": "状态更新失败：%s" % e}, 500)
        return self._json({"ok": True,
                           "data": {"alert_id": alert_id, "status": "ignored"}})

    def _handle_alert_investigate(self, alert_id: str):
        """v1.5.33：POST /api/alerts/<id>/investigate —— 从告警一键发起一轮调查。

        复用 /api/run 的同一套 start_job 与权限判断；默认「只读采集档」：
        allow_write=True（采集 + 出报告）、allow_exec=False（不远程下发执行）、18 步。
        """
        if auth_layer.AUTH.enabled:
            usr = self._session_user()
            if not self._require_user(usr):
                return
            self._auth_user = usr
            if not self._check_csrf(usr):
                return
        else:
            self._auth_user = None
        rec = alert_store.STORE.find_by_alert_id(alert_id)
        if not rec:
            return self._json({"ok": False, "error": "告警不存在"}, 404)
        cid = str(rec.get("case_id") or "").strip()
        if not cid or not case_exists(self.root, cid):
            return self._json({"ok": False, "error": "该告警还没有关联案件，无法发起调查"}, 409)
        if rec.get("status") in ("ignored", "suppressed"):
            return self._json({"ok": False, "error": "该告警已忽略 / 已抑制，不能发起调查"}, 409)
        if get_run().get("on"):
            return self._json({"ok": False, "error": "当前已有排查在运行，请等它结束或先停止"}, 409)
        if not self._auth_case_run(cid, new_case=False):
            return
        meta = case_alert_meta(self.root, cid)
        target = _alert_target_for_asset(meta.get("asset"))
        task = alert_investigate_task(meta, target)
        tpw = str((target or {}).get("pw") or "")[:256]
        ok, msg = start_job(self.root, task, allow_write=True, allow_exec=False,
                            redact_mode="normal", max_turns=18, case_id=cid, target_pw=tpw)
        qpos = 0
        if ok:
            with RLOCK:
                qpos = QUEUE_POS.get(msg, 0)
        self._audit_write("alert.investigate", cid, {"alert_id": alert_id}, ok, "" if ok else msg)
        return self._json({"ok": ok, "case": msg if ok else "", "queued": bool(qpos),
                           "position": qpos, "error": "" if ok else msg},
                          200 if ok else 409)

    def _handle_alert_suppress(self, alert_id: str):
        """POST /api/alerts/<alert_id>/suppress：按该告警的 asset/rule 建抑制规则。

        body: {"scope":"alert|asset_rule|rule", "days":7|30|0, "reason":"可选"}
        days=0 表示永久；缺省 7。
        """
        if auth_layer.AUTH.enabled:
            usr = self._session_user()
            if not self._require_user(usr):
                return
            self._auth_user = usr
            if not self._check_csrf(usr):
                return
        else:
            self._auth_user = None
        rec = alert_store.STORE.find_by_alert_id(alert_id)
        if not rec:
            return self._json({"ok": False, "error": "告警不存在"}, 404)
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            body = {}
        if not isinstance(body, dict):
            body = {}
        scope = str(body.get("scope") or "asset_rule").strip()
        if scope not in ("alert", "asset_rule", "rule"):
            return self._json({"ok": False, "error": "非法 scope"}, 400)
        try:
            days = int(body.get("days", 7))
        except (TypeError, ValueError):
            return self._json({"ok": False, "error": "days 必须是整数"}, 400)
        if days < 0:
            return self._json({"ok": False, "error": "days 不能为负"}, 400)
        until = None
        if days > 0:
            until = (datetime.datetime.now(datetime.timezone.utc)
                     + datetime.timedelta(days=days)
                     ).strftime("%Y-%m-%dT%H:%M:%SZ")
        who = (getattr(self, "_auth_user", None) or {}).get("user", "local")
        try:
            sid = alert_store.STORE.add_suppression(
                scope,
                asset_fp=rec.get("asset_fp") or "",
                rule_fp=rec.get("rule_fp") or "",
                alert_id=alert_id,
                until=until,
                reason=str(body.get("reason") or ""),
                created_by=who)
        except Exception as e:
            return self._json({"ok": False, "error": "抑制规则创建失败：%s" % e}, 500)
        return self._json({"ok": True,
                           "data": {"id": sid, "scope": scope, "until": until}})

    def _handle_suppression_delete(self, sid: int):
        """DELETE /api/suppressions/<id>：删除一条抑制规则。"""
        if auth_layer.AUTH.enabled:
            usr = self._session_user()
            if not self._require_user(usr):
                return
            self._auth_user = usr
            if not self._check_csrf(usr):
                return
        else:
            self._auth_user = None
        n = alert_store.STORE.delete_suppression(sid)
        if not n:
            return self._json({"ok": False, "error": "抑制规则不存在"}, 404)
        return self._json({"ok": True, "data": {"deleted": n}})

    def do_POST(self):
        u = urlparse(self.path)
        # ── ARCH-006：v1 POST（key 管理 / tasks / evidences 等）──
        if u.path.startswith("/api/v1/"):
            import uuid
            self._v1_rid = uuid.uuid4().hex[:12]
            return self._handle_v1_post(u)
        # ── 告警处置（v1.5 切片 2-A）：动态路径，须在 ALLOWED 精确匹配之前拦 ──
        m_alert_ign = re.fullmatch(r"/api/alerts/([^/]+)/ignore", u.path)
        if m_alert_ign:
            return self._handle_alert_ignore(m_alert_ign.group(1))
        # ── 告警抑制（v1.5 切片 2-B-1）：同样在 ALLOWED 之前拦 ──
        m_alert_sup = re.fullmatch(r"/api/alerts/([^/]+)/suppress", u.path)
        if m_alert_sup:
            return self._handle_alert_suppress(m_alert_sup.group(1))
        # ── 告警一键发起调查（v1.5.33）：同样在 ALLOWED 之前拦 ──
        m_alert_inv = re.fullmatch(r"/api/alerts/([^/]+)/investigate", u.path)
        if m_alert_inv:
            return self._handle_alert_investigate(m_alert_inv.group(1))
        ALLOWED = ("/api/run", "/api/run/inject", "/api/run/stop", "/api/config", "/api/probe", "/api/target", "/api/targets",
                   "/api/case_state", "/api/evidences", "/api/iocs", "/api/comments",
                   "/api/case_owner", "/api/case_members",
                   "/api/approvals", "/api/approvals/decide",
                   "/api/mentions/read",
                   "/api/auth/login", "/api/auth/logout",
                   "/api/auth/users", "/api/auth/user",
                   "/api/tasks", "/api/targets", "/api/targets/test", "/api/report/generate", "/api/keys")
        if u.path not in ALLOWED:
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return self._json({"ok": False, "error": "请求体必须是 JSON"}, 400)
        if not isinstance(body, dict):
            return self._json({"ok": False, "error": "请求体必须是 JSON 对象"}, 400)

        # ── ARCH-005 鉴权 POST 路由（login 公开；其余需登录）──────────
        if u.path == "/api/auth/login":
            return self._handle_login(body)
        # 以下端点 auth on 时需登录 + CSRF
        if auth_layer.AUTH.enabled:
            usr = self._session_user()
            if not self._require_user(usr):
                return
            self._auth_user = usr
            if u.path != "/api/auth/logout":
                if not self._check_csrf(usr):
                    return
        else:
            self._auth_user = None

        if u.path == "/api/auth/logout":
            return self._handle_logout()

        if u.path in ("/api/auth/users", "/api/auth/user"):
            return self._handle_users(body, u.path)

        # ── 网页端 API Key：批量清空已吊销（POST /api/keys/purge-revoked）──
        if u.path == "/api/keys/purge-revoked":
            if auth_layer.AUTH.enabled:
                usr = getattr(self, "_auth_user", None)
                if not usr or not auth_layer.AUTH.can_manage_users(usr.get("role", "")):
                    return self._json({"ok": False, "error": "权限不足"}, 403)
            n = api_keys.STORE.purge_revoked()
            self._audit_write("key.purge", str(n), None, True, "" if n else "无已吊销密钥")
            return self._json({"ok": True, "purged": n})

        # ── 网页端 API Key：创建（POST /api/keys）──────────────────
        if u.path == "/api/keys":
            if auth_layer.AUTH.enabled:
                usr = getattr(self, "_auth_user", None)
                if not usr or not auth_layer.AUTH.can_manage_users(usr.get("role", "")):
                    return self._json({"ok": False, "error": "权限不足"}, 403)
            label = str(body.get("label") or "").strip()
            if not label:
                return self._json({"ok": False, "error": "label 不能为空"}, 400)
            role = str(body.get("role") or "viewer").strip()
            if role not in api_keys.VALID_ROLES:
                return self._json({"ok": False, "error": "非法角色：%s" % role}, 400)
            allowed_cidrs = body.get("allowed_cidrs")
            if allowed_cidrs is not None:
                _c, cerr = api_keys.STORE.validate_cidrs(allowed_cidrs)
                if cerr:
                    _f, _bad = cerr if isinstance(cerr, tuple) else (cerr, "")
                    return self._json({"ok": False,
                                       "error": "%s 包含无效 CIDR：%s" % (_f, _bad)}, 400)
            expires_days = body.get("expires_days")
            expires_at = None
            if expires_days is not None:
                try:
                    days = int(expires_days)
                except (TypeError, ValueError):
                    return self._json({"ok": False, "error": "expires_days 必须是整数"}, 400)
                if days < 0:
                    return self._json({"ok": False, "error": "expires_days 不能为负"}, 400)
                if days > 0:
                    exp = datetime.datetime.now(datetime.timezone.utc) + \
                        datetime.timedelta(days=days)
                    expires_at = exp.strftime("%Y-%m-%dT%H:%M:%SZ")
            who = (getattr(self, "_auth_user", None) or {}).get("user", "local")
            try:
                krec, plain = api_keys.STORE.create_key(
                    label, role, created_by=who, expires_at=expires_at,
                    allowed_cidrs=allowed_cidrs)
            except ValueError as e:
                return self._json({"ok": False, "error": str(e)}, 400)
            self._audit_write("key.create", "key_%d" % krec["id"], None, True,
                              "label=%s role=%s" % (label, role))
            return self._json({
                "ok": True, "key_id": krec["id"], "key": plain,
                "label": krec["label"], "role": krec["role"],
                "created_at": krec["created_at"],
                "expires_at": krec["expires_at"],
            }, 201)

        # ── 任务/待办：新建（POST /api/tasks）────────────────────────
        if u.path == "/api/tasks":
            usr = getattr(self, "_auth_user", None)
            if auth_layer.AUTH.enabled and not usr:
                return self._auth_deny(401, "未登录")
            created_by = (usr.get("user", "local") if usr else "local")
            title = str(body.get("title") or "").strip()
            ok, err = task_store.validate_title(title)
            if not ok:
                return self._json({"ok": False, "error": err}, 400)
            status = str(body.get("status") or "pending")
            if status not in task_store.VALID_STATUS:
                return self._json({"ok": False, "error": "状态非法"}, 400)
            task = task_store.STORE.create_task(
                title=title,
                case_id=str(body.get("case_id") or "").strip() or None,
                assignee=str(body.get("assignee") or "").strip() or None,
                due=str(body.get("due") or "").strip() or None,
                created_by=created_by)
            self._audit_write("task.create", str(task.get("id", "")),
                              {"title": title[:80]}, True, "")
            return self._json({"ok": True, "task": task}, 200)

        # ── F-05 报告生成（写案件 out/，需案件级写权限）──────────────
        if u.path == "/api/report/generate":
            cid = str(body.get("case_id") or "").strip()
            template = str(body.get("template") or "brief").strip()
            fmt = str(body.get("format") or "md").strip()
            if not self._auth_case_write(cid):
                return
            ok, rel, info = generate_report(self.root, cid, template, fmt)
            if not ok:
                return self._json({"ok": False,
                                   "error": info.get("error", "生成失败")}, 400)
            # ★ F-05：写操作审计在 auth off 单机模式也要记录（_audit_write 会跳过），
            #   否则 /api/audit 在单机模式恒空、无法导出。who=local（本地操作）。
            auth_layer.AUTH.audit("local", "admin", "report.generate", cid,
                                  after={"template": template, "format": fmt, "file": rel},
                                  result="ok", ip=self._client_ip())
            return self._json({"ok": True, "file": rel, "size": info.get("size", 0),
                               "rejected": bool(info.get("rejected")),
                               "no_target_evidence": bool(info.get("no_target_evidence"))}, 200)

        if u.path == "/api/config":
            if not self._auth_perm("model_config"):
                return
            ok, err, view = save_config(body)
            return self._json({"ok": ok, "error": err, "config": view}, 200 if ok else 400)

        if u.path == "/api/probe":
            if not self._auth_perm("model_config"):
                return
            ok, data = run_probe(bool(body.get("deep")))
            data["ok"] = ok
            return self._json(data, 200)

        # ── v1.5.43 多人协作②：高危执行「第二人审批」────────────────────
        if u.path == "/api/approvals":
            cid = str(body.get("id") or "").strip()
            if not safe_case(self.root, cid):
                return self._json({"ok": False, "error": "案例不存在"}, 404)
            if not auth_layer.AUTH.enabled:
                return self._json({"ok": False,
                                   "error": "单机模式无需审批：勾选「允许执行类工具」即可"}, 400)
            if not self._auth_case_write(cid):
                return
            usr = getattr(self, "_auth_user", None) or {}
            reason = str(body.get("reason") or "").strip()
            if len(reason) < 4:
                return self._json({"ok": False, "error": "请填写申请事由（4 字以上）"}, 400)
            rec = ir_approvals.create(auth_layer.AUTH.auth_dir, cid, reason[:300],
                                      usr.get("user", ""), usr.get("role", ""))
            self._audit_write("approval.request", rec["id"],
                              {"case": cid, "reason": reason[:120]}, True, "")
            return self._json({"ok": True, "item": rec}, 200)

        if u.path == "/api/approvals/decide":
            if not auth_layer.AUTH.enabled:
                return self._json({"ok": False, "error": "单机模式无需审批"}, 400)
            aid = str(body.get("aid") or "").strip()
            decision = str(body.get("decision") or "").strip()
            rec0 = ir_approvals.get(auth_layer.AUTH.auth_dir, aid)
            if not rec0:
                return self._json({"ok": False, "error": "找不到该审批申请"}, 404)
            if not self._auth_case_write(rec0.get("case_id", "")):
                return
            usr = getattr(self, "_auth_user", None) or {}
            ok, err, rec = ir_approvals.decide(
                auth_layer.AUTH.auth_dir, aid, usr.get("user", ""), decision,
                str(body.get("note") or "")[:200])
            self._audit_write("approval.decide", aid,
                              {"case": rec0.get("case_id"), "decision": decision}, ok, err)
            return self._json({"ok": ok, "error": err, "item": rec} if ok
                              else {"ok": False, "error": err}, 200 if ok else 400)

        # ── v1.5.45：评论 @我 的服务端已读水位 ────────────────────────────
        if u.path == "/api/mentions/read":
            if not auth_layer.AUTH.enabled:
                return self._json({"ok": True})
            usr = getattr(self, "_auth_user", None) or {}
            me = usr.get("user", "")
            ts = str(body.get("ts") or "").strip()
            if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$", ts):
                ts = time.strftime("%Y-%m-%dT%H:%M:%S")
            newts = _mentions_mark_read(me, ts)
            return self._json({"ok": True, "read_ts": newts})

        # ── v1.5.44 多人协作③：案件成员授权（members 可写 / viewers 只读）──
        if u.path == "/api/case_members":
            cid = str(body.get("id") or "").strip()
            d = safe_case(self.root, cid)
            if not d:
                return self._json({"ok": False, "error": "案例不存在"}, 404)
            if not auth_layer.AUTH.enabled:
                return self._json({"ok": False, "error": "单机模式无需成员授权"}, 400)
            usr = getattr(self, "_auth_user", None) or {}
            if not usr:
                self._perm_deny()
                return
            role = usr.get("role", "")
            if role != "admin" and auth_layer.AUTH._acl_level(
                    cid, usr.get("user", ""), role) < 3:
                self._perm_deny()
                return

            def _names(key):
                raw = body.get(key) or []
                if isinstance(raw, str):
                    raw = re.split(r"[,，\s]+", raw)
                out = []
                for x in raw:
                    n = str(x or "").strip()
                    if n and n not in out:
                        out.append(n)
                return out

            members = _names("members")
            viewers = _names("viewers")
            acl0 = dict(auth_layer.AUTH.store.get_case_acl(cid) or {})
            owner = str(acl0.get("owner") or "")
            if owner and (owner in members or owner in viewers):
                return self._json(
                    {"ok": False, "error": "负责人已是案件 owner，不用再列进成员/只读"}, 400)
            for n in members + viewers:
                _uu = auth_layer.AUTH.store.get_user(n)
                if not _uu or _uu.get("disabled"):
                    return self._json({"ok": False, "error": "用户不存在或已禁用：%s" % n}, 400)
            acl = {"owner": owner, "members": members, "viewers": viewers}
            auth_layer.AUTH.store.set_case_acl(cid, acl)
            self._audit_write("case.members.set", cid,
                              {"members": members, "viewers": viewers}, True, "")
            return self._json({"ok": True, "acl": acl}, 200)

        # ── v1.5.42 多人协作①：负责人分派（写 case_state.owner + 案件 ACL）────
        if u.path == "/api/case_owner":
            cid = str(body.get("id") or "").strip()
            d = safe_case(self.root, cid)
            if not d:
                return self._json({"ok": False, "error": "案例不存在"}, 404)
            new_owner = str(body.get("owner") or "").strip()
            usr = getattr(self, "_auth_user", None) or {}
            if auth_layer.AUTH.enabled:
                if not usr:
                    self._perm_deny()
                    return
                role = usr.get("role", "")
                # 只有 admin 或案件 ACL owner（级别 3）能改负责人
                if role != "admin" and auth_layer.AUTH._acl_level(
                        cid, usr.get("user", ""), role) < 3:
                    self._perm_deny()
                    return
                if new_owner:
                    _u = auth_layer.AUTH.store.get_user(new_owner)
                    if not _u or _u.get("disabled"):
                        return self._json(
                            {"ok": False,
                             "error": "负责人必须是平台内已启用的用户（或留空取消指派）"}, 400)
            _note = str(body.get("note") or "").strip()[:200]
            st = load_state(d)
            old_owner = str(st.get("owner") or "")
            if old_owner != new_owner:
                _h = list(st.get("owner_history") or [])
                _h.append({"from": old_owner, "to": new_owner,
                           "by": (getattr(self, "_auth_user", None) or {}).get("user", "") or "local",
                           "at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                           "note": _note})
                st["owner_history"] = _h[-50:]
            st["owner"] = new_owner
            st["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            save_state(d, st)
            if auth_layer.AUTH.enabled:
                acl = dict(auth_layer.AUTH.store.get_case_acl(cid) or {})
                members = list(acl.get("members") or [])
                viewers = list(acl.get("viewers") or [])
                prev = str(acl.get("owner") or "")
                if new_owner:
                    if prev and prev != new_owner and prev not in members:
                        members.append(prev)
                    members = [m for m in members if m != new_owner]
                    viewers = [v for v in viewers if v != new_owner]
                    acl.update({"owner": new_owner, "members": members, "viewers": viewers})
                else:
                    acl.update({"owner": "", "members": members, "viewers": viewers})
                auth_layer.AUTH.store.set_case_acl(cid, acl)
            self._audit_write("case.owner.assign", cid,
                              {"from": old_owner, "to": new_owner}, True, "")
            return self._json({"ok": True, "owner": new_owner, "previous": old_owner}, 200)

        # ── P1 状态流转 + 模块化案例（写入）────────────────────────────
        if u.path == "/api/case_state":
            cid = str(body.get("id") or "").strip()
            d = safe_case(self.root, cid)
            if not d:
                return self._json({"ok": False, "error": "案例不存在"}, 404)
            # ACL：状态流转需案件级权限（admin/owner/member，非终态）
            if not self._auth_case_flow(cid):
                return
            target = str(body.get("state") or "").strip()
            cur = load_state(d).get("state", "")
            ok, err, view = transition_state(d, target)
            # 阶段 3：状态变化回写 SOAR（仅 SOAR 来源案件；入队不阻塞主流程）。
            # 结案单独用 case.closed 事件，其余状态流转用 state.changed。
            if ok:
                info = alert_store.STORE.alert_info(cid)
                if info:
                    ev = "case.closed" if view.get("state") == "已结案" else "state.changed"
                    alert_store.STORE.enqueue_outbox(
                        cid, ev,
                        {"event_id": None, "case_id": cid,
                         "alert_id": info.get("alert_id"),
                         "state": view.get("state"), "previous_state": cur,
                         "updated_at": view.get("updated_at"),
                         "report_available": os.path.exists(
                             os.path.join(d, "报告.md")),
                         "operator": self._task_current_user(),
                         "source": info.get("source"),
                         "dedupe_key": info.get("dedupe_key")},
                        dedupe_key="%s:%s" % (ev, cur))
            self._audit_write("case_state.transition", cid,
                              {"from": cur, "to": target}, ok, err)
            return self._json(dict(view, ok=ok, error=err) if ok
                              else {"ok": False, "error": err},
                              200 if ok else 400)

        if u.path in ("/api/evidences", "/api/iocs", "/api/comments"):
            cid = str(body.get("id") or "").strip()
            d = safe_case(self.root, cid)
            if not d:
                return self._json({"ok": False, "error": "案例不存在"}, 404)
            # ACL：写证据/IOC/评论需案件级 member+
            if not self._auth_case_write(cid):
                return
            kind = u.path[5:]   # evidences / iocs / comments
            # v1.5.42 多人协作：评论作者以登录会话为准（不信客户端 body.author）
            if kind == "comments" and auth_layer.AUTH.enabled:
                _cu = getattr(self, "_auth_user", None) or {}
                if _cu.get("user"):
                    body["author"] = _cu.get("user")
            ok, err, item = add_mod(d, kind, body)
            self._audit_write("case.%s.add" % kind, cid, None, ok, err)
            return self._json(dict(item, ok=ok, error=err) if ok
                              else {"ok": False, "error": err},
                              200 if ok else 400)

        # ★ 2026-12-13 运行中注入：用户补充情报/指令，下一轮喂给模型
        if u.path == "/api/targets/test":
            tid = str(body.get("id") or "").strip()
            cur = None
            if tid:
                cur = next((x for x in load_targets() if x.get("id") == tid), None)
                if cur is None:
                    return self._json({"ok": False, "detail": "凭据不存在"}, 404)
            host = (cur or {}).get("host") or str(body.get("host") or "")
            user = (cur or {}).get("user") or str(body.get("user") or "")
            osn = (cur or {}).get("os") or str(body.get("os") or "linux")
            pw = (cur or {}).get("pw") or str(body.get("pw") or "")
            res = test_target(host, user, pw, osn)
            self._audit_write("target.test", tid or host, None, bool(res.get("ok")), res.get("detail", "")[:80])
            return self._json(res)

        if u.path == "/api/targets":
            tid = str(body.get("id") or "").strip()
            items = load_targets()
            if body.get("delete"):
                if not tid:
                    return self._json({"ok": False, "error": "缺少 id"}, 400)
                kept = [x for x in items if x.get("id") != tid]
                save_targets(kept)
                self._audit_write("target.delete", tid, None, True, "")
                return self._json({"ok": True, "deleted": tid})
            host = str(body.get("host") or "").strip()
            if not host:
                return self._json({"ok": False, "error": "请填写目标机 IP"}, 400)
            cur = next((x for x in items if x.get("id") == tid), None) if tid else None
            if cur is None:
                # ★ 秒级时间戳会撞：同一秒保存两条 → 同 id → 测试/编辑取到第一条（2026-12-14 实测）
                _new = tid or ("t-" + time.strftime("%Y%m%d%H%M%S") + "-" + os.urandom(2).hex())
                while any(x.get("id") == _new for x in items):
                    _new = "t-" + time.strftime("%Y%m%d%H%M%S") + "-" + os.urandom(2).hex()
                cur = {"id": _new, "pw": ""}
                items.append(cur)
            cur["os"] = "windows" if str(body.get("os") or "").lower() == "windows" else "linux"
            cur["host"] = host[:120]
            cur["user"] = str(body.get("user") or "").strip()[:60]
            cur["note"] = str(body.get("note") or "").strip()[:200]
            pw = body.get("pw")
            if isinstance(pw, str) and pw.strip():
                cur["pw"] = pw[:256]
            if body.get("forget_pw"):
                cur["pw"] = ""
            cur["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            save_targets(items)
            self._audit_write("target.save", cur["id"], None, True, cur["host"])
            return self._json({"ok": True, "item": public_target(cur)})

        if u.path == "/api/run/stop":
            ag = AGENT_REF.get("ref")
            if ag is None:
                return self._json({"ok": False, "error": "当前没有正在运行的排查"}, 409)
            ag.stop_requested = True
            self._audit_write("run.stop", get_run().get("case") or "", None, True, "")
            # v1.5.4：文案与行为对齐——实测停止后 报告.md 仍是 33B 占位壳，不再承诺「兜底出报告」
            return self._json({"ok": True, "msg": "已请求停止：当前步骤结束后生效。本次不生成报告，已采证据仍保留在案件 out/ 目录，可自行查看或重跑"})

        if u.path == "/api/run/inject":
            txt = str(body.get("text") or "").strip()
            if len(txt) < 2:
                return self._json({"ok": False, "error": "补充内容太短"}, 400)
            ag = AGENT_REF.get("ref")
            if not ag or not get_run()["on"]:
                return self._json({"ok": False, "error": "当前没有在运行的排查"}, 409)
            try:
                n = ag.push_user_message(txt)
            except Exception as e:                      # noqa: BLE001
                return self._json({"ok": False, "error": "注入失败：%s" % e}, 500)
            with RLOCK:
                RUN["injects"] = int(RUN.get("injects") or 0) + 1
            self._audit_write("run.inject", get_run()["case"] or "", None, True, txt[:80])
            return self._json({"ok": True, "queued": n})

        task = str(body.get("task") or "").strip()
        if len(task) < 4:
            return self._json({"ok": False, "error": "请至少写一句现场情况（4 字以上）"}, 400)

        cid = str(body.get("case_id") or "").strip()
        # ★ 新建模式禁止撞名：否则用户填了个已存在的案件名，会静默覆盖旧报告与审计链。
        #   这是「新建 vs 续查」两条路径唯一必须区分的地方，其余逻辑完全复用。
        if body.get("new_case") and cid and case_exists(self.root, cid):
            return self._json(
                {"ok": False, "error": "案件「%s」已存在。新建不能覆盖旧案件："
                                       "换个名字，或改用「续查已有案件」。" % cid}, 409)

        # ARCH-005 ACL：新建需「创建案件」权限；续查需案件 member+；无 ACL 老案件 admin 全权
        if not self._auth_case_run(cid, new_case=bool(body.get("new_case"))):
            return

        # ── v1.5.44：新建案件时可直接指定负责人（#wzOwner 接线）──────────────
        _new_case = bool(body.get("new_case"))
        _owner_new = str(body.get("owner") or "").strip() if _new_case else ""
        if _owner_new:
            if auth_layer.AUTH.enabled:
                _ou = auth_layer.AUTH.store.get_user(_owner_new)
                if not _ou or _ou.get("disabled"):
                    return self._json({"ok": False,
                                       "error": "负责人必须是平台内已启用的用户"}, 400)
            elif len(_owner_new) > 40:
                return self._json({"ok": False, "error": "负责人名字最长 40 字"}, 400)

        # ── v1.5.43 多人协作②：auth on 时 allow_exec 必须先有第二人审批 ──────
        allow_exec = bool(body.get("allow_exec", False))
        _apv = None
        _apv_user = ""
        if allow_exec and auth_layer.AUTH.enabled:
            usr = getattr(self, "_auth_user", None) or {}
            _apv_user = usr.get("user", "")
            if not cid:
                return self._json(
                    {"ok": False, "code": "approval_required",
                     "error": "多用户模式下开启「允许执行类工具」需要先发起第二人审批：请先填写案件名再申请"}, 403)
            _apv = ir_approvals.usable_for(auth_layer.AUTH.auth_dir, cid, _apv_user)
            if not _apv:
                return self._json(
                    {"ok": False, "code": "approval_required",
                     "error": "高危执行（允许执行类工具）需要第二人审批：先在案件页「高危执行审批」"
                              "发起申请，由另一名有权限的成员批准（批准后 30 分钟内有效，仅申请人可用一次）"}, 403)
        ok, msg = start_job(
            self.root, task,
            allow_write=bool(body.get("allow_write", True)),
            allow_exec=allow_exec,
            redact_mode=str(body.get("redact") or "normal"),
            max_turns=max(3, min(int(body.get("max_turns") or 12), 30)),
            case_id=cid,
            target_pw=resolve_target_pw(body),
        )
        if ok and _apv:
            ir_approvals.consume(auth_layer.AUTH.auth_dir, _apv["id"], _apv_user)
            self._audit_write("approval.used", _apv["id"], {"case": cid}, True, "")
        if ok and _new_case and _owner_new:
            _nd = safe_case(self.root, msg)
            if _nd:
                _st = load_state(_nd)
                _st["owner"] = _owner_new
                _h = list(_st.get("owner_history") or [])
                _h.append({"from": "", "to": _owner_new,
                           "by": (getattr(self, "_auth_user", None) or {}).get("user", "") or "local",
                           "at": time.strftime("%Y-%m-%dT%H:%M:%S"), "note": ""})
                _st["owner_history"] = _h[-50:]
                _st["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
                save_state(_nd, _st)
                if auth_layer.AUTH.enabled:
                    _acl = dict(auth_layer.AUTH.store.get_case_acl(msg) or {})
                    _m = list(_acl.get("members") or [])
                    _v = list(_acl.get("viewers") or [])
                    _me = (getattr(self, "_auth_user", None) or {}).get("user", "")
                    if _me and _me != _owner_new and _me not in _m:
                        _m.append(_me)
                    _m = [x for x in _m if x != _owner_new]
                    _v = [x for x in _v if x != _owner_new]
                    _acl.update({"owner": _owner_new, "members": _m, "viewers": _v})
                    auth_layer.AUTH.store.set_case_acl(msg, _acl)
                self._audit_write("case.owner.assign", msg,
                                  {"from": "", "to": _owner_new}, True, "")
        _qpos = 0
        if ok:
            with RLOCK:
                _qpos = QUEUE_POS.get(msg, 0)
        self._audit_write("run.start", cid or "(new)", None, ok, "" if ok else msg)
        return self._json({"ok": ok, "case": msg if ok else "", "queued": bool(_qpos),
                           "position": _qpos, "error": "" if ok else msg},
                          200 if ok else 409)

    # ── ARCH-006：v1 POST 路由 ──────────────────────────────────────
    def _handle_v1_post(self, u):
        path = u.path
        # SOAR 告警接入：体积上限 2MB（设计 §2.3），超出 413——先于读 body 检查，
        # 避免把超大请求体整段读进内存。
        if path == "/api/v1/alerts":
            try:
                n0 = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n0 = 0
            if n0 > ALERT_MAX_BODY:
                return self._v1_err(413, "payload_too_large", "请求体过大（上限 2MB）")
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return self._v1_err(400, "bad_request", "请求体必须是 JSON")
        if not isinstance(body, dict):
            return self._v1_err(400, "bad_request", "请求体必须是 JSON 对象")

        # key 创建（admin，返回明文一次）
        if path == "/api/v1/keys":
            rec = self._v1_auth()
            if not rec:
                return
            if not self._v1_perm("user_manage"):
                return self._v1_err(403, "forbidden", "需要 admin 权限")
            label = str(body.get("label") or "").strip()
            role = str(body.get("role") or "viewer").strip()
            if role not in api_keys.VALID_ROLES:
                return self._v1_err(400, "validation_error",
                                    "非法角色", {"field": "role"})
            scopes = body.get("scopes")
            if scopes is not None and not isinstance(scopes, list):
                return self._v1_err(400, "validation_error",
                                    "scopes 必须是数组", {"field": "scopes"})
            cidrs = body.get("allowed_cidrs")
            if cidrs is not None:
                _c, cerr = api_keys.STORE.validate_cidrs(cidrs)
                if cerr:
                    _f, _bad = cerr if isinstance(cerr, tuple) else (cerr, "")
                    return self._v1_err(400, "validation_error",
                                        "%s 包含无效 CIDR：%s" % (_f, _bad),
                                        {"field": _f})
            expires = str(body.get("expires_at") or "").strip() or None
            try:
                krec, plain = api_keys.STORE.create_key(
                    label, role, scopes, created_by=rec.get("label") or "api",
                    expires_at=expires, allowed_cidrs=cidrs)
            except ValueError as e:
                return self._v1_err(400, "validation_error", str(e))
            self._v1_audit("key.create", "key_%d" % krec["id"], 200)
            return self._json_v1({"key_id": krec["id"], "api_key": plain,
                                  "label": krec["label"], "role": krec["role"],
                                  "created_at": krec["created_at"]}, 201)

        # 其余 v1 POST 需 key
        rec = self._v1_auth()
        if not rec:
            return

        # ── SOAR 告警接入（入站，阶段 1）──
        if path == "/api/v1/alerts":
            return self._handle_alert_ingest(body, rec)

        # 新建任务
        if path == "/api/v1/tasks":
            if not self._v1_perm("create_case"):
                return self._v1_err(403, "forbidden", "无创建权限")
            title = str(body.get("title") or "").strip()
            ok, err = task_store.validate_title(title)
            if not ok:
                return self._v1_err(400, "validation_error", err,
                                    {"field": "title"})
            status = str(body.get("status") or "pending")
            if status not in task_store.VALID_STATUS:
                return self._v1_err(400, "validation_error", "状态非法",
                                    {"field": "status"})
            task = task_store.STORE.create_task(
                title=title,
                case_id=str(body.get("case_id") or "").strip() or None,
                assignee=str(body.get("assignee") or "").strip() or None,
                due=str(body.get("due") or "").strip() or None,
                created_by=rec.get("label") or "api")
            self._v1_audit("task.create", str(task.get("id", "")), 201)
            return self._json_v1({"task": task}, 201)

        # ── F-05 报告生成（v1，权限同导出）──
        if path == "/api/v1/report/generate":
            if not self._v1_perm("export_report"):
                return self._v1_err(403, "forbidden", "无导出权限")
            cid = str(body.get("case_id") or "").strip()
            template = str(body.get("template") or "brief").strip()
            fmt = str(body.get("format") or "md").strip()
            d = self._v1_case_acl(cid)
            if not d:
                return
            ok, rel, info = generate_report(self.root, cid, template, fmt)
            if not ok:
                return self._v1_err(400, "validation_error",
                                    info.get("error", "生成失败"))
            self._v1_audit("report.generate", cid, 201)
            return self._json_v1({"file": rel, "size": info.get("size", 0)}, 201)

        # 追加证据/IOC/评论
        m = re.fullmatch(r"/api/v1/cases/([^/]+)/(evidences|iocs|comments)", path)
        if m:
            cid, kind = m.group(1), m.group(2)
            d = self._v1_case_acl(cid)
            if not d:
                return
            # 写入需案件级写权限（key 角色）
            if not auth_layer.AUTH.can_write_case(cid, "", rec.get("role", "viewer")):
                return self._v1_err(403, "case_not_in_acl", "无写入权限")
            ok, err, item = add_mod(d, kind, body)  # 模块级 add_mod
            if not ok:
                return self._v1_err(400, "validation_error", err)
            self._v1_audit("case.%s.add" % kind, cid, 201)
            return self._json_v1({"item": item}, 201)

        return self._v1_err(404, "not_found", "接口不存在")

    # ── SOAR 告警接入（入站，阶段 1）─────────────────────────────────
    def _handle_alert_ingest(self, body: dict, rec: dict):
        """POST /api/v1/alerts：接收 SOAR 告警 → 幂等去重 → 自动建案 → 原文留证。

        设计 docs/09 §2。只做入站，不做回写（阶段 2）。
        - 权限：ingest 角色（PERM_INGEST）；无此权限 403。
        - 幂等：(source, alert_id) 唯一键，重复投递 200 + duplicate:true + 已有 case_id。
        - 建案：case-alert-<source>-<alert_id>，初始状态「草稿」，不跑 agent。
        - 留证：inbound/<alert_id>.json（raw 原文 + sha256）+ alert.json（元数据）。
        """
        # 权限：ingest 角色专属（设计 §5；不能建 key / 不能读全量，靠权限隔离）
        if not self._v1_perm("ingest"):
            return self._v1_err(403, "forbidden", "无告警接入权限")

        # 必填校验：缺失 → 400 + 指明字段
        missing = [f for f in ALERT_REQUIRED
                   if not str(body.get(f) or "").strip()]
        if missing:
            return self._v1_err(400, "validation_error",
                                "缺少必填字段", {"field": missing[0],
                                                  "fields": missing})

        alert_id = str(body.get("alert_id") or "").strip()
        source = str(body.get("source") or "").strip()
        title = str(body.get("title") or "").strip()
        if len(title) > 200:
            return self._v1_err(400, "validation_error",
                                "title 过长（≤200）", {"field": "title"})

        severity = str(body.get("severity") or "info").strip()
        if severity not in ALERT_SEVERITIES:
            return self._v1_err(400, "validation_error",
                                "非法 severity", {"field": "severity"})

        occurred_at = str(body.get("occurred_at") or "").strip()
        asset = body.get("asset")
        if asset is not None and not isinstance(asset, dict):
            return self._v1_err(400, "validation_error",
                                "asset 必须是对象", {"field": "asset"})
        rule = body.get("rule")
        if rule is not None and not isinstance(rule, dict):
            return self._v1_err(400, "validation_error",
                                "rule 必须是对象", {"field": "rule"})
        raw = body.get("raw")
        if raw is not None and not isinstance(raw, (dict, list)):
            # raw 允许任意 JSON；非 dict/list（如字符串/数字）原样留存也可，不强约束
            pass

        # 幂等去重：唯一键 (source, alert_id)
        key_label = rec.get("label") or ("key_%d" % rec.get("id", 0))
        # ── 归并键（阶段 2）：同 asset + 同 rule 24h 内归并到同一案件 ──
        asset_fp = _alert_merge_fp(asset, ("host", "ip", "name"))
        rule_fp = _alert_merge_fp(rule, ("id", "name"))
        known = alert_store.STORE.find(source, alert_id)
        # ── 抑制检查（切片 2-B-1）：先判抑制，命中就不建案、不归并 ──
        sup = None
        if not known:
            sup = alert_store.STORE.is_suppressed(
                asset_fp=asset_fp, rule_fp=rule_fp, alert_id=alert_id)
        merge_target = None if known or sup else alert_store.STORE.find_merge_target(
            asset_fp, rule_fp)
        # ── 归并否决（v1.5 切片 3）：不再按 24h 切窗口，改为按案件状态判定 ──
        #   ① 主案件已结案 → 同源告警开新一轮新案
        #   ② 新告警严重度高于主案件 → 强制开新案（升级信号不能被埋掉）
        merge_decision = "no_target"
        if sup:
            merge_decision = "suppressed"
        elif known:
            merge_decision = "duplicate"
        elif merge_target:
            deny = None
            _mcdir = safe_case(self.root, merge_target["case_id"])
            if _mcdir is None:
                deny = "new_closed_primary"
            else:
                try:
                    _pstate = (load_state(_mcdir) or {}).get("state")
                except Exception:
                    _pstate = None
                if _pstate == "已结案":
                    deny = "new_closed_primary"
                else:
                    try:
                        _psev = (read_json(os.path.join(_mcdir, "alert.json"))
                                 or {}).get("severity", "")
                    except Exception:
                        _psev = ""
                    # 主案件严重度缺失/未知时不判升格：老案件不因缺字段被误拆
                    if (_psev in SEVERITY_RANK
                            and SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK[_psev]):
                        deny = "new_severity_upgrade"
            if deny:
                merge_target = None
                merge_decision = deny
            else:
                merge_decision = "merged"
        primary_case = (merge_target["case_id"] if merge_target
                        else _alert_case_id(source, alert_id))
        is_new, existing = alert_store.STORE.claim(
            source, alert_id, primary_case, key_label,
            asset_fp=asset_fp, rule_fp=rule_fp,
            merged_into=(merge_target["case_id"] if merge_target else None))

        case_id = existing["case_id"]
        merged_into = existing.get("merged_into")
        # 抑制态（切片 2-B-1）：入库但不建案件目录。
        # ⚠ 有意取舍：抑制态不建案件目录，就没有安全的位置存放 inbound 原文
        #   （不能写进别的案件目录，也不引入隐藏目录），故本片不落原文；
        #   原文仍保留在 SOAR 侧的原始请求，审计以 result=suppressed 记录。
        if sup and is_new:
            try:
                alert_store.STORE.set_status(alert_id, "suppressed")
            except Exception:
                pass
        # 建案目录（仅新登记且未命归并时创建；重复投递/归并/抑制绝不建新案）
        if is_new and not merged_into and not sup:
            cdir = safe_case(self.root, case_id)
            if cdir is None:
                # 案件目录不存在（新登记）——创建。_alert_case_id 已保证 case_id
                # 是单层合法目录名（不含 / \\ 与 ..），创建后安全路径必然命中。
                raw_dir = os.path.join(self.root, case_id)
                try:
                    os.makedirs(raw_dir, exist_ok=True)
                except OSError as e:
                    return self._v1_err(500, "internal_error",
                                        "无法创建案件目录：%s" % e)
                cdir = safe_case(self.root, case_id)
                if cdir is None:
                    # 理论上不可达（_alert_case_id 清洗保证），防御性兜底
                    return self._v1_err(400, "validation_error",
                                        "案件名不合法", {"field": "case_id"})

            # 原文留证：inbound/<alert_id>.json（raw 原样 + sha256）
            inbound_dir = os.path.join(cdir, "inbound")
            try:
                os.makedirs(inbound_dir, exist_ok=True)
            except OSError as e:
                return self._v1_err(500, "internal_error",
                                    "无法创建 inbound 目录：%s" % e)
            # 原文 = 完整告警载荷（含字段，不丢元信息）；sha256 据此计算
            raw_bytes = json.dumps(body, ensure_ascii=False,
                                   separators=(",", ":")).encode("utf-8")
            import hashlib as _hl
            raw_sha = _hl.sha256(raw_bytes).hexdigest()
            inbound_path = os.path.join(inbound_dir, "%s.json" % alert_id)
            try:
                with open(inbound_path, "w", encoding="utf-8", newline="\n") as f:
                    json.dump(body, f, ensure_ascii=False, indent=2)
            except OSError as e:
                return self._v1_err(500, "internal_error",
                                    "无法写入告警原文：%s" % e)

            # alert.json：元数据（不动 run.json）
            alert_json = {
                "source": source,
                "alert_id": alert_id,
                "severity": severity,
                "asset": asset,
                "rule": rule,
                "occurred_at": occurred_at,
                "dedupe_key": alert_store.STORE.dedupe_key(source, alert_id),
                "raw_sha256": raw_sha,
                "ingested_by": key_label,
                "ingested_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "title": title,
            }
            try:
                with open(os.path.join(cdir, "alert.json"), "w",
                          encoding="utf-8", newline="\n") as f:
                    json.dump(alert_json, f, ensure_ascii=False, indent=2)
            except OSError as e:
                return self._v1_err(500, "internal_error",
                                    "无法写入 alert.json：%s" % e)

            # 初始状态：草稿（写 case_state.json）
            save_state(cdir, {"state": "草稿", "history": [],
                              "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S")})
            # 阶段 3：回写 SOAR（建案事件，入队不阻塞；仅 SOAR 来源案件产生）
            alert_store.STORE.enqueue_outbox(
                case_id, "case.created",
                {"event_id": None, "case_id": case_id, "alert_id": alert_id,
                 "state": "草稿", "previous_state": None,
                 "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                 "report_available": False, "operator": "ingest",
                 "source": source, "dedupe_key": alert_store.STORE.dedupe_key(source, alert_id)})
            # 报告占位（与 start_job 一致，保证前端能渲染）
            if not os.path.exists(os.path.join(cdir, "报告.md")):
                with open(os.path.join(cdir, "报告.md"), "w",
                          encoding="utf-8", newline="\n") as f:
                    f.write("# 应急响应报告（待填）\n")

        # ── 归并分支：命中同 asset+rule 24h 主案件 → 不建新案，原文并入 ──
        if is_new and merged_into:
            cdir = safe_case(self.root, merged_into)
            if cdir is None:
                return self._v1_err(500, "internal_error",
                                    "主案件目录不可用：%s" % merged_into)
            inbound_dir = os.path.join(cdir, "inbound")
            try:
                os.makedirs(inbound_dir, exist_ok=True)
            except OSError as e:
                return self._v1_err(500, "internal_error",
                                    "无法创建 inbound 目录：%s" % e)
            import hashlib as _hlm
            _rb = json.dumps(body, ensure_ascii=False,
                             separators=(",", ":")).encode("utf-8")
            raw_sha = _hlm.sha256(_rb).hexdigest()
            try:
                with open(os.path.join(inbound_dir, "%s.json" % alert_id),
                          "w", encoding="utf-8", newline="\n") as f:
                    json.dump(body, f, ensure_ascii=False, indent=2)
            except OSError as e:
                return self._v1_err(500, "internal_error",
                                    "无法写入告警原文：%s" % e)
            aj_path = os.path.join(cdir, "alert.json")
            try:
                aj = read_json(aj_path)
            except Exception:
                aj = {}
            if not isinstance(aj, dict):
                aj = {}
            merged = aj.get("merged")
            if not isinstance(merged, list):
                merged = []
            merged.append({
                "alert_id": alert_id,
                "source": source,
                "title": title,
                "severity": severity,
                "occurred_at": occurred_at,
                "ingested_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "ingested_by": key_label,
                "raw_sha256": raw_sha,
            })
            aj["merged"] = merged
            aj["asset_fp"] = asset_fp
            aj["rule_fp"] = rule_fp
            try:
                with open(aj_path, "w", encoding="utf-8", newline="\n") as f:
                    json.dump(aj, f, ensure_ascii=False, indent=2)
            except OSError as e:
                return self._v1_err(500, "internal_error",
                                    "无法更新 alert.json：%s" % e)

        # 审计：每次接入（含重复投递）都落，result=created|duplicate|merged
        # 直接调 auth_layer.AUTH.audit（_v1_audit 的 result 只有 ok/fail，无法表达 created/duplicate）
        if sup:
            result_label = "suppressed"
        elif merged_into:
            result_label = "merged"
        elif is_new:
            result_label = "created"
        else:
            result_label = "duplicate"
        # 归并时回报主案件当前状态（不是「草稿」——主案件可能已在处置中）
        resp_state = "草稿"
        if merged_into:
            try:
                _cd = safe_case(self.root, case_id)
                if _cd:
                    resp_state = (load_state(_cd) or {}).get("state") or "草稿"
            except Exception:
                resp_state = "草稿"
        who = key_label
        auth_layer.AUTH.audit(
            who, rec.get("role", "ingest"), "alert.ingest", case_id,
            after={"path": self.path,
                   "status": 201 if is_new else 200,
                   "result": result_label,
                   "merged_into": merged_into,
                   "dedupe_key": alert_store.STORE.dedupe_key(source, alert_id),
                   "source": source, "alert_id": alert_id,
                   "ip": self._client_ip()},
            result=result_label,
            ip=self._client_ip())
        return self._json_v1(
            {"case_id": case_id, "duplicate": not is_new,
             "state": resp_state,
             "created": bool(is_new and not merged_into and not sup),
             "merged_into": merged_into,
             "suppressed": bool(sup),
             "suppression": ({"scope": sup.get("scope"),
                              "until": sup.get("until")} if sup else None),
             "merge_decision": merge_decision,
             "asset_fp": asset_fp or None, "rule_fp": rule_fp or None},
            201 if is_new else 200,
            meta_extra={"dedupe_key": alert_store.STORE.dedupe_key(source, alert_id),
                        "merged_into": merged_into,
                        "source_ip": self._client_ip()})

    # ── 任务/待办：PATCH/DELETE（sqlite3 持久化）─────────────────────
    def _task_id_from_path(self, path: str) -> int | None:
        """/api/tasks/<id> → id；非法返回 None。"""
        m = re.fullmatch(r"/api/tasks/(\d+)", path)
        return int(m.group(1)) if m else None

    def _task_current_user(self) -> str:
        usr = getattr(self, "_auth_user", None)
        return (usr.get("user", "local") if usr else "local")

    def do_PATCH(self):
        u = urlparse(self.path)
        # ── ARCH-006：v1 PATCH（tasks/<id>、keys/<id>）──
        if u.path.startswith("/api/v1/"):
            import uuid
            self._v1_rid = uuid.uuid4().hex[:12]
            return self._handle_v1_patch(u)
        tid = self._task_id_from_path(u.path)
        if tid is None:
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        if auth_layer.AUTH.enabled:
            usr = self._session_user()
            if not self._require_user(usr):
                return
            self._auth_user = usr
            if not self._check_csrf(usr):
                return
        else:
            self._auth_user = None
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return self._json({"ok": False, "error": "请求体必须是 JSON"}, 400)
        if not isinstance(body, dict):
            return self._json({"ok": False, "error": "请求体必须是 JSON 对象"}, 400)

        task = task_store.STORE.get_task(tid)
        if not task:
            return self._json({"ok": False, "error": "任务不存在"}, 404)
        # 权限：创建者或 admin 可改（auth off 全放行）
        me = self._task_current_user()
        if auth_layer.AUTH.enabled:
            role = (getattr(self, "_auth_user", None) or {}).get("role", "")
            is_admin = role == "admin"
            if not (is_admin or task.get("created_by") == me):
                return self._json({"ok": False, "error": "权限不足"}, 403)
        # 校验：status 白名单、title 长度
        if "status" in body and body["status"] not in task_store.VALID_STATUS:
            return self._json({"ok": False, "error": "状态非法"}, 400)
        if "title" in body:
            ok, err = task_store.validate_title(str(body["title"]))
            if not ok:
                return self._json({"ok": False, "error": err}, 400)
        updated = task_store.STORE.update_task(tid, body)
        self._audit_write("task.update", str(tid),
                          {"status": updated.get("status", "")}, True, "")
        return self._json({"ok": True, "task": updated}, 200)

    # ── ARCH-006：v1 PATCH 路由 ────────────────────────────────────
    def _handle_v1_patch(self, u):
        path = u.path
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return self._v1_err(400, "bad_request", "请求体必须是 JSON")
        if not isinstance(body, dict):
            return self._v1_err(400, "bad_request", "请求体必须是 JSON 对象")
        rec = self._v1_auth()
        if not rec:
            return

        # 更新任务
        m = re.fullmatch(r"/api/v1/tasks/(\d+)", path)
        if m:
            tid = int(m.group(1))
            task = task_store.STORE.get_task(tid)
            if not task:
                return self._v1_err(404, "not_found", "任务不存在")
            # 创建者或 admin（key 角色）
            if not (rec.get("role") == "admin" or
                    task.get("created_by") == (rec.get("label") or "api")):
                return self._v1_err(403, "forbidden", "权限不足")
            if "status" in body and body["status"] not in task_store.VALID_STATUS:
                return self._v1_err(400, "validation_error", "状态非法",
                                    {"field": "status"})
            if "title" in body:
                ok, err = task_store.validate_title(str(body["title"]))
                if not ok:
                    return self._v1_err(400, "validation_error", err,
                                        {"field": "title"})
            updated = task_store.STORE.update_task(tid, body)
            self._v1_audit("task.update", str(tid), 200)
            return self._json_v1({"task": updated})

        # 更新 key（label/role/scopes/expires_at，admin）
        m = re.fullmatch(r"/api/v1/keys/(\d+)", path)
        if m:
            if not self._v1_perm("user_manage"):
                return self._v1_err(403, "forbidden", "需要 admin 权限")
            kid = int(m.group(1))
            fields = {}
            if "label" in body:
                fields["label"] = str(body["label"]).strip()
            if "role" in body:
                r = str(body["role"]).strip()
                if r not in api_keys.VALID_ROLES:
                    return self._v1_err(400, "validation_error", "非法角色",
                                        {"field": "role"})
                fields["role"] = r
            if "scopes" in body:
                if not isinstance(body["scopes"], list):
                    return self._v1_err(400, "validation_error",
                                        "scopes 必须是数组", {"field": "scopes"})
                fields["scopes"] = body["scopes"]
            if "allowed_cidrs" in body:
                _c, cerr = api_keys.STORE.validate_cidrs(body["allowed_cidrs"])
                if cerr:
                    _f, _bad = cerr if isinstance(cerr, tuple) else (cerr, "")
                    return self._v1_err(400, "validation_error",
                                        "%s 包含无效 CIDR：%s" % (_f, _bad),
                                        {"field": _f})
                fields["allowed_cidrs"] = body["allowed_cidrs"]
            if "expires_at" in body:
                fields["expires_at"] = str(body["expires_at"]).strip() or None
            try:
                updated = api_keys.STORE.update_key(kid, fields)
            except ValueError as e:
                return self._v1_err(400, "validation_error", str(e))
            if not updated:
                return self._v1_err(404, "not_found", "key 不存在")
            self._v1_audit("key.update", str(kid), 200)
            # 去掉 key_hash 再返回
            updated.pop("key_hash", None)
            try:
                updated["allowed_cidrs"] = json.loads(
                    updated.get("allowed_cidrs") or "[]")
            except (ValueError, TypeError):
                updated["allowed_cidrs"] = []
            return self._json_v1({"key": updated})

        return self._v1_err(404, "not_found", "接口不存在")

    # ── ARCH-006：v1 DELETE 路由 ───────────────────────────────────
    def _handle_v1_delete(self, u):
        path = u.path
        rec = self._v1_auth()
        if not rec:
            return

        # 吊销 key（admin）
        m = re.fullmatch(r"/api/v1/keys/(\d+)", path)
        if m:
            if not self._v1_perm("user_manage"):
                return self._v1_err(403, "forbidden", "需要 admin 权限")
            kid = int(m.group(1))
            ok = api_keys.STORE.revoke_key(kid)
            if not ok:
                return self._v1_err(404, "not_found", "key 不存在或已吊销")
            self._v1_audit("key.revoke", str(kid), 200)
            return self._json_v1({"revoked": kid})

        # 删除任务（创建者或 admin）
        m = re.fullmatch(r"/api/v1/tasks/(\d+)", path)
        if m:
            tid = int(m.group(1))
            task = task_store.STORE.get_task(tid)
            if not task:
                return self._v1_err(404, "not_found", "任务不存在")
            if not (rec.get("role") == "admin" or
                    task.get("created_by") == (rec.get("label") or "api")):
                return self._v1_err(403, "forbidden", "权限不足")
            ok = task_store.STORE.delete_task(tid)
            self._v1_audit("task.delete", str(tid), 200)
            return self._json_v1({"deleted": tid})

        return self._v1_err(404, "not_found", "接口不存在")

    def do_DELETE(self):
        u = urlparse(self.path)
        # ── ARCH-006：v1 DELETE（tasks/<id>、keys/<id> 吊销）──
        if u.path.startswith("/api/v1/"):
            import uuid
            self._v1_rid = uuid.uuid4().hex[:12]
            return self._handle_v1_delete(u)
        # ── 网页端 API Key：吊销（DELETE /api/keys/<id>）──────────────
        m = re.fullmatch(r"/api/keys/(\d+)", u.path)
        if m:
            if auth_layer.AUTH.enabled:
                usr = self._session_user()
                if not self._require_user(usr):
                    return
                self._auth_user = usr
                if not self._check_csrf(usr):
                    return
                if not auth_layer.AUTH.can_manage_users(usr.get("role", "")):
                    return self._json({"ok": False, "error": "权限不足"}, 403)
            kid = int(m.group(1))
            q = parse_qs(u.query)
            purge = (q.get("purge", ["0"])[0] == "1")
            if purge:
                # ★ 硬删（仅限已吊销，保护有效密钥）——DELETE /api/keys/<id>?purge=1
                if not api_keys.STORE.get_key_by_id(kid):
                    return self._json({"ok": False, "error": "key 不存在"}, 404)
                ok = api_keys.STORE.delete_key(kid)
                self._audit_write("key.delete", str(kid), None, ok,
                                  "" if ok else "仅可删除已吊销密钥")
                return self._json({"ok": ok, "deleted": kid}, 200 if ok else 400)
            if not api_keys.STORE.get_key_by_id(kid):
                return self._json({"ok": False, "error": "key 不存在"}, 404)
            ok = api_keys.STORE.revoke_key(kid)
            self._audit_write("key.revoke", str(kid), None, ok,
                              "" if ok else "key 已吊销或不存在")
            return self._json({"ok": ok, "revoked": kid}, 200 if ok else 400)

        # ── 抑制规则：删除（DELETE /api/suppressions/<id>）────────────
        m_sup = re.fullmatch(r"/api/suppressions/(\d+)", u.path)
        if m_sup:
            return self._handle_suppression_delete(int(m_sup.group(1)))

        tid = self._task_id_from_path(u.path)
        if tid is None:
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        if auth_layer.AUTH.enabled:
            usr = self._session_user()
            if not self._require_user(usr):
                return
            self._auth_user = usr
            if not self._check_csrf(usr):
                return
        else:
            self._auth_user = None

        task = task_store.STORE.get_task(tid)
        if not task:
            return self._json({"ok": False, "error": "任务不存在"}, 404)
        me = self._task_current_user()
        if auth_layer.AUTH.enabled:
            role = (getattr(self, "_auth_user", None) or {}).get("role", "")
            is_admin = role == "admin"
            if not (is_admin or task.get("created_by") == me):
                return self._json({"ok": False, "error": "权限不足"}, 403)
        ok = task_store.STORE.delete_task(tid)
        self._audit_write("task.delete", str(tid), None, ok, "" if ok else "删除失败")
        return self._json({"ok": ok, "deleted": tid}, 200 if ok else 400)

    # ── ARCH-005 鉴权辅助（login/logout/users + 权限点/ACL 校验 + 审计）──
    def _handle_login(self, body: dict):
        A = auth_layer.AUTH
        if not A.enabled:
            return self._json({"ok": False, "error": "鉴权未开启（--auth off）"}, 400)
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        ip = self._client_ip()
        # T-01a：登录接口独立限流（10 次/分/IP），与业务 key 限流分开
        ok_rate, retry = A.login_rate_check(ip)
        if not ok_rate:
            self._pending_headers = {"Retry-After": str(retry)}
            return self._json({"ok": False, "error": "登录请求过于频繁，请稍后再试"}, 429)
        # v1.5.59：图形验证码（一次性、先于口令校验；自动化实例可显式 IR_HUNTER_CAPTCHA=off）
        if getattr(A, "captcha_required", True):
            _cid = str(body.get("captcha_id") or "")
            _ctext = str(body.get("captcha_text") or "")
            _cok, _cerr = A.verify_captcha(_cid, _ctext) if (_cid and _ctext) else (False, "missing")
            if not _cok:
                _cmsg = {"missing": "请输入验证码", "expired": "验证码已过期，请点击图片刷新",
                         "invalid": "验证码错误，请重试"}.get(_cerr, "验证码错误")
                return self._json({"ok": False, "error": _cmsg, "captcha_error": _cerr,
                                   "captcha_required": True}, 400)
        if A.is_locked(ip):
            self._pending_headers = {"Retry-After": str(A.fail_lock_sec)}
            return self._json({"ok": False, "error": "登录失败次数过多，已锁定，请 15 分钟后再试"}, 429)
        ok, err, sess = A.authenticate(username, password, ip)
        if not ok or not sess:
            A.audit(username, "", "auth.login", username, result="fail:" + err[:80],
                    ip=ip)
            return self._json({"ok": False, "error": err}, 401)
        self._set_session_cookie(sess["sid"], sess["csrf"])
        A.audit(username, sess["role"], "auth.login", username, ip=ip)
        role = sess["role"]
        return self._json({
            "ok": True, "username": username, "role": role,
            "role_label": auth_layer.ROLE_LABEL.get(role, role),
            "csrf": sess["csrf"],
            "perms": sorted(A.perms_of(role)),
        })

    def _handle_logout(self):
        A = auth_layer.AUTH
        sid = getattr(self, "_session_sid", "")
        usr = getattr(self, "_auth_user", None) or {}
        if sid:
            A.destroy_session(sid)
        self._clear_session_cookie()
        if A.enabled:
            A.audit(usr.get("user", ""), usr.get("role", ""), "auth.logout",
                    usr.get("user", ""), ip=self._client_ip())
        return self._json({"ok": True})

    def _handle_users(self, body: dict, path: str):
        A = auth_layer.AUTH
        if not A.enabled:
            return self._json({"ok": False, "error": "鉴权未开启"}, 400)
        usr = getattr(self, "_auth_user", None)
        if not usr or not A.can_manage_users(usr.get("role", "")):
            return self._json({"ok": False, "error": "权限不足"}, 403)
        who = usr.get("user", "")
        if path == "/api/auth/users" and self.command == "POST":
            # 创建用户
            uname = str(body.get("username") or "").strip()
            pwd = str(body.get("password") or "")
            role = str(body.get("role") or "").strip()
            ok, err = A.create_user(uname, pwd, role)
            if ok:
                A.audit(who, usr.get("role", ""), "auth.user.create", uname,
                        after={"role": role}, ip=self._client_ip())
            return self._json({"ok": ok, "error": err}, 200 if ok else 400)
        # 修改角色 / 禁用 / 重置口令（action 字段）
        action = str(body.get("action") or "").strip()
        uname = str(body.get("username") or "").strip()
        if action == "set_role":
            role = str(body.get("role") or "").strip()
            ok, err = A.set_user_role(uname, role)
            if ok:
                A.audit(who, usr.get("role", ""), "auth.user.role", uname,
                        after={"role": role}, ip=self._client_ip())
            return self._json({"ok": ok, "error": err}, 200 if ok else 400)
        if action == "set_disabled":
            dis = bool(body.get("disabled"))
            ok, err = A.set_user_disabled(uname, dis)
            if ok:
                A.audit(who, usr.get("role", ""), "auth.user.role", uname,
                        after={"disabled": dis}, ip=self._client_ip())
            return self._json({"ok": ok, "error": err}, 200 if ok else 400)
        if action == "reset_password":
            np = str(body.get("password") or "")
            ok, err = A.reset_password(uname, np)
            if ok:
                A.audit(who, usr.get("role", ""), "auth.user.role", uname,
                        after={"action": "reset_password"}, ip=self._client_ip())
            return self._json({"ok": ok, "error": err}, 200 if ok else 400)
        return self._json({"ok": False, "error": "未知操作"}, 400)

    def _auth_perm(self, perm: str) -> bool:
        """全局权限点校验（auth off 放行；auth on 需权限）。"""
        if not auth_layer.AUTH.enabled:
            return True
        usr = getattr(self, "_auth_user", None)
        if not usr or not auth_layer.AUTH.role_has(usr.get("role", ""), perm):
            self._perm_deny()
            return False
        return True

    def _auth_case(self, cid: str) -> dict | None:
        """返回案件目录，并做 ACL 查看校验。auth off 返回目录。"""
        d = safe_case(self.root, cid)
        if not d:
            self._json({"error": "案例不存在"}, 404)
            return None
        if auth_layer.AUTH.enabled:
            usr = getattr(self, "_auth_user", None)
            if not usr or not auth_layer.AUTH.can_view(
                    cid, usr.get("user", ""), usr.get("role", "")):
                self._perm_deny()
                return None
        return d

    def _auth_case_write(self, cid: str) -> bool:
        if not auth_layer.AUTH.enabled:
            return True
        usr = getattr(self, "_auth_user", None)
        if not usr or not auth_layer.AUTH.can_write_case(
                cid, usr.get("user", ""), usr.get("role", "")):
            self._perm_deny()
            return False
        return True

    def _auth_case_flow(self, cid: str) -> bool:
        if not auth_layer.AUTH.enabled:
            return True
        usr = getattr(self, "_auth_user", None)
        if not usr:
            self._perm_deny()
            return False
        d = safe_case(self.root, cid)
        cur = load_state(d).get("state", "") if d else ""
        if not auth_layer.AUTH.can_flow(cid, usr.get("user", ""), usr.get("role", ""), cur):
            self._perm_deny()
            return False
        return True

    def _auth_case_run(self, cid: str, new_case: bool) -> bool:
        if not auth_layer.AUTH.enabled:
            return True
        usr = getattr(self, "_auth_user", None)
        if not usr:
            self._perm_deny()
            return False
        role = usr.get("role", "")
        if new_case:
            if not auth_layer.AUTH.can_create_case(role):
                self._perm_deny()
                return False
        else:
            if not auth_layer.AUTH.can_write_case(cid, usr.get("user", ""), role):
                self._perm_deny()
                return False
        return True

    def _audit_write(self, action: str, target: str, extra: dict | None,
                     ok: bool, err: str) -> None:
        """写操作审计（auth off 不记录；on 记录）。"""
        if not auth_layer.AUTH.enabled:
            return
        usr = getattr(self, "_auth_user", None) or {}
        A = auth_layer.AUTH
        A.audit(usr.get("user", ""), usr.get("role", ""), action, target,
                after=extra, result="ok" if ok else ("fail:" + (err or "")[:80]),
                ip=self._client_ip())


def main() -> int:
    ap = argparse.ArgumentParser(description="猎影 · 本地 WebUI")
    ap.add_argument("--cases-root", default=os.path.join(HERE, "_cases"))
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1",
                    help="绑定地址（默认 127.0.0.1 只回环；非回环必须 --auth on）")
    ap.add_argument("--open", action="store_true", help="启动后自动打开浏览器")
    ap.add_argument("--auth", choices=["off", "on"], default="off",
                    help="鉴权模式：off=单机兼容（默认），on=多用户 B 形态")
    ap.add_argument("--auth-init-admin", default="",
                    help="首次启动创建管理员：--auth-init-admin 用户名（配合 --auth on）")
    ap.add_argument("--tls-cert", default="",
                    help="TLS 证书 PEM 路径（可选；传了才启用 TLS，默认明文）")
    ap.add_argument("--tls-key", default="",
                    help="TLS 私钥 PEM 路径（配合 --tls-cert）")
    a = ap.parse_args()

    root = os.path.abspath(a.cases_root)
    os.makedirs(root, exist_ok=True)
    Handler.root = root

    # ── 审计隔离守卫（2026-12-11 测试污染教训）──
    # 测试/多实例场景：非默认端口 或 IR_HUNTER_DB 被覆盖，但 IR_HUNTER_AUTH_DIR
    # 未设置时，auth_layer.AUTH.audit 会写入真实 app/_auth/audit.log，污染线上审计。
    # 只警告不阻断（正常单机 8765 不受影响）。
    _is_test_env = (a.port != 8765 or os.environ.get("IR_HUNTER_DB"))
    if _is_test_env and not os.environ.get("IR_HUNTER_AUTH_DIR"):
        print("!==============================================================")
        print("! 警告：当前实例使用非默认端口或 IR_HUNTER_DB，但未设置")
        print("!       IR_HUNTER_AUTH_DIR。审计将写入真实 app/_auth/audit.log！")
        print("! 测试隔离要求：设置 IR_HUNTER_AUTH_DIR=<临时目录> 指向独立")
        print("!       审计目录（与 IR_HUNTER_DB、--cases-root 三件套齐备）。")
        print("!==============================================================")

    # ── T-01a：绑定地址与鉴权门禁（代码级，不靠文档）──
    host = a.host or "127.0.0.1"
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if not loopback and a.auth != "on":
        print("错误：检测到绑定 %s 但未启用鉴权，已拒绝启动。" % host)
        print("修复指引：请加 --auth on 并 --auth-init-admin <用户名> 初始化管理员；"
              "或保持默认 127.0.0.1（单机模式）。")
        return 3
    if a.tls_cert and not a.tls_key:
        print("错误：--tls-cert 需配合 --tls-key 使用。")
        return 4

    # ── ARCH-005 鉴权初始化 ──
    auth_layer.AUTH.enabled = (a.auth == "on")
    if a.auth == "on":
        if a.auth_init_admin:
            name = a.auth_init_admin.strip()
            if not auth_layer.AUTH.user_exists(name):
                import getpass
                pwd = os.environ.get("IR_HUNTER_INIT_PASSWORD") or getpass.getpass(
                    "管理员「%s」口令（≥8 位）：" % name)
                ok, err = auth_layer.AUTH.create_user(name, pwd, "admin")
                if ok:
                    print("已创建管理员：%s" % name)
                else:
                    print("创建管理员失败：%s" % err)
                    return 1
            else:
                print("管理员「%s」已存在，跳过创建" % name)
        # 必须存在至少一个管理员，否则拒绝启动（防锁死，Q-B）
        if not any(u.get("role") == "admin" and not u.get("disabled")
                   for u in auth_layer.AUTH.store.list_users()):
            print("错误：--auth on 需要至少一个管理员。"
                  "请用 --auth-init-admin <用户名> 创建。")
            return 2

    srv = ThreadingHTTPServer((host, a.port), Handler)   # T-01a：可绑定非回环
    if a.tls_cert and a.tls_key:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.tls_cert, a.tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    else:
        scheme = "http"
    # T-01a 第二批：给监听 socket 设短超时，serve_forever 每 0.5s 醒来检查
    # shutdown 标志。否则 socket 阻塞（timeout=None）时 shutdown() 只置标志，
    # 主线程 select 永不醒来，SIGTERM 优雅关停会挂死。
    srv.socket.settimeout(0.5)
    Handler.bind_host = host
    Handler.bind_scheme = scheme
    url = "%s://%s:%d/" % (scheme, "127.0.0.1" if loopback else host, a.port)
    print("猎影工作台：%s" % url)
    print("案例根：%s" % root)
    print("鉴权：%s" % ("开启（多用户）" if a.auth == "on" else "关闭（单机兼容）"))
    print("监听：%s（%s）" % (host, "TLS" if a.tls_cert else "明文"))
    # ── T-01a 第二批：启动日志一行（容器运维友好）──
    _db_path = task_store.STORE.db_path
    print("监听 %s:%d，鉴权 %s，数据 %s" % (
        host, a.port, "on" if a.auth == "on" else "off", _db_path))
    if a.open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    # ── T-01a 第二批：SIGTERM/SIGINT 优雅关停 ──
    _stop = {"flag": False}

    # ── 阶段 3：SOAR 回写投递器（后台线程；未配置回调时只入队不投递）──
    _outbox_worker = alert_store.STORE.start_delivery_worker(_stop)
    if alert_store.soar_configured():
        print("SOAR 回写投递器：已启动（回调 %s）" % alert_store.soar_callback_url())
    else:
        print("SOAR 回写投递器：未配置 SOAR_CALLBACK_URL/SOAR_HMAC_SECRET，"
              "仅入队不投递（配置后自动投递）")

    # ── 阶段 4：告警文件落地适配器（非 webhook 来源；IR_HUNTER_ALERT_INBOX）──
    _inbox_dir = (os.environ.get("IR_HUNTER_ALERT_INBOX") or "").strip()
    if _inbox_dir:
        import alert_inbox
        alert_inbox.start_worker(a.cases_root, _inbox_dir, _stop)
        print("告警文件适配器：已启动（目录 %s）" % _inbox_dir)
    else:
        print("告警文件适配器：未配置 IR_HUNTER_ALERT_INBOX，未启动")

    def _graceful(signum, _frame):
        if _stop["flag"]:
            return
        _stop["flag"] = True
        try:
            print("\n收到信号 %s，正在优雅关停…" % signum, flush=True)
            # srv.shutdown() 必须从其他线程调：serve_forever 在主线程，若在信号
            # 处理里直接调 shutdown() 会等 serve_forever 退出，而 serve_forever
            # 要等本信号处理返回才能继续——同线程自等，死锁。开守护线程调它。
            threading.Thread(target=srv.shutdown, daemon=True).start()
        except Exception as e:
            print("关停异常：%s" % e)

    try:
        import signal
        signal.signal(signal.SIGTERM, _graceful)
        signal.signal(signal.SIGINT, _graceful)
    except (ValueError, AttributeError):
        # 非主线程等场景 signal.signal 不可用——退回 KeyboardInterrupt 捕获
        pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
    finally:
        # 关闭 server 与 sqlite 连接，正常退出 0
        try:
            srv.server_close()
        except Exception:
            pass
        for _store in (task_store.STORE, api_keys.STORE, alert_store.STORE):
            try:
                _store.close()
            except Exception:
                pass
        # JsonStore（auth_layer）无持久连接，close 方法不存在则跳过
        try:
            _auth_store = getattr(auth_layer.AUTH, "store", None)
            if _auth_store is not None and hasattr(_auth_store, "close"):
                _auth_store.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
