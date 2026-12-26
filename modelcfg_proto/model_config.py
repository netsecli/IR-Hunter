#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
model_config.py — 「用户自配模型 API」配置层原型（纯标准库 · 零第三方依赖）

为什么需要这个文件
------------------
把专家包封装成独立 exe 后，模型不再由宿主提供，改为**用户自己填 API**。
于是必须回答三个问题，本原型逐条落地并自证：

  ① 配置放哪儿 —— 固定位置、单一真源、可覆盖，绝不散落在包目录或报告里
  ② 密钥怎么存 —— Windows：DPAPI 按当前用户加密，磁盘上不存在明文；Linux：0600 权限文件；
     两者界面都只显示掩码，密钥永不落 model.json
  ③ 模型能不能用 —— 用户填的模型质量不可控，必须做**能力自检 + 能力指纹**，
     不支持工具调用的直接降级并显式声明（与包内 env_probe/冒烟同一套哲学）

子命令
------
    python model_config.py set   --provider deepseek --model deepseek-chat --api-key sk-xxx
    python model_config.py set   --provider ollama --base-url http://127.0.0.1:11434/v1 --model qwen2.5:14b
    python model_config.py show                      # 只显示掩码，不打印明文
    python model_config.py test                      # 单次连通性（1 个 token 级）
    python model_config.py probe [--deep]            # 能力自检 P1~P4，输出能力指纹
    python model_config.py selftest                  # 配置层自身的自证（不需要网络）
    python model_config.py clear                     # 删除配置与密钥

退出码
------
    0 通过 · 1 失败 · 2 配置缺失 · 3 平台不支持 · 4 参数错误

★ 纪律：密钥**永不**写进 model.json、**永不**进日志/报告；只在内存里活一次。
★ 本文件属原型，放在 _staging/ 下，未进专家包 —— 进包须走升版流程（H-40）。
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import getpass
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from ctypes import wintypes

APP = "IR-Hunter"
CFG_NAME = "model.json"
KEY_NAME = "model.key.dpapi"
ENTROPY = b"IR-Hunter.modelcfg.v1"

# provider 预设：base_url 与鉴权头。key_required=False 的本地端点可不填 key。
PROVIDERS = {
    "openai":      {"base_url": "https://api.openai.com/v1", "hdr": "Authorization", "key_required": True},
    "deepseek":    {"base_url": "https://api.deepseek.com/v1", "hdr": "Authorization", "key_required": True},
    "dashscope":   {"base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1", "hdr": "Authorization", "key_required": True},
    "moonshot":    {"base_url": "https://api.moonshot.cn/v1", "hdr": "Authorization", "key_required": True},
    "zhipu":       {"base_url": "https://open.bigmodel.cn/api/paas/v4", "hdr": "Authorization", "key_required": True},
    "siliconflow": {"base_url": "https://api.siliconflow.cn/v1", "hdr": "Authorization", "key_required": True},
    "azure":       {"base_url": "", "hdr": "api-key", "key_required": True},
    "ollama":      {"base_url": "http://127.0.0.1:11434/v1", "hdr": "Authorization", "key_required": False},
    "vllm":        {"base_url": "http://127.0.0.1:8000/v1", "hdr": "Authorization", "key_required": False},
    "oneapi":      {"base_url": "", "hdr": "Authorization", "key_required": True},
    "custom":      {"base_url": "", "hdr": "Authorization", "key_required": False},
}


# ---------------------------------------------------------------- 平台与 DPAPI

IS_WIN = os.name == "nt"


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob_in(data: bytes):
    """输入 blob：返回 (buffer, blob)，buffer 必须保持存活到调用结束。"""
    buf = ctypes.create_string_buffer(data, len(data))
    blob = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return buf, blob


def _blob_out(blob: DATA_BLOB) -> bytes:
    raw = ctypes.string_at(blob.pbData, blob.cbData)
    ctypes.windll.kernel32.LocalFree(ctypes.cast(blob.pbData, ctypes.c_void_p))
    return raw


def dpapi_protect(plain: bytes) -> bytes:
    return _dpapi(plain, protect=True)


def dpapi_unprotect(cipher: bytes) -> bytes:
    return _dpapi(cipher, protect=False)


def _dpapi(data: bytes, protect: bool) -> bytes:
    if not IS_WIN:
        raise OSError("DPAPI 仅 Windows 可用")
    crypt32 = ctypes.windll.crypt32
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p,
                   ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
                   wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
    fn.restype = wintypes.BOOL
    in_buf, in_blob = _blob_in(data)
    ent_buf, ent_blob = _blob_in(ENTROPY)
    out = DATA_BLOB()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    ok = fn(ctypes.byref(in_blob), None, ctypes.byref(ent_blob), None, None,
            CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out))
    del in_buf, ent_buf
    if not ok:
        raise OSError("DPAPI 调用失败（当前用户上下文不可用？）")
    return _blob_out(out)


# ---------------------------------------------------------------- 配置读写

def cfg_dir(override: str | None) -> str:
    if override:
        return os.path.abspath(override)
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    return os.path.join(base, APP)


def cfg_path(d: str) -> str:
    return os.path.join(d, CFG_NAME)


def key_filename() -> str:
    """密钥文件名：Windows 用 DPAPI 后缀，Linux 用 0600 权限文件。"""
    return KEY_NAME if IS_WIN else "model.key"


def key_path(d: str) -> str:
    return os.path.join(d, key_filename())


def load_cfg(d: str) -> dict:
    p = cfg_path(d)
    if not os.path.exists(p):
        return {}
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def save_cfg(d: str, cfg: dict) -> None:
    os.makedirs(d, exist_ok=True)
    p = cfg_path(d)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)


def save_key(d: str, key: str) -> str:
    """密钥落盘：Windows 用 DPAPI，Linux 用 0600 权限文件。返回存储形态描述（不含真值）。"""
    os.makedirs(d, exist_ok=True)
    if IS_WIN:
        blob = dpapi_protect(key.encode("utf-8"))
        with open(key_path(d), "wb") as f:
            f.write(blob)
        return "DPAPI(user) %d B" % len(blob)
    # ★ Linux：0600 权限明文文件（容器边界即隔离层；与 IR_MODEL_KEY 环境变量同等暴露面）
    p = key_path(d)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(key)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    os.chmod(p, 0o600)
    return "file(0600) %d B" % len(key.encode("utf-8"))


def load_key(d: str) -> str:
    p = key_path(d)
    if not os.path.exists(p):
        return ""
    if IS_WIN:
        with open(p, "rb") as f:
            return dpapi_unprotect(f.read()).decode("utf-8")
    # ★ Linux：读 0600 文件；权限宽于 600 打警告（不阻断）
    mode = os.stat(p).st_mode & 0o777
    if mode & 0o077:
        print("警告：密钥文件权限宽于 0600（%o），建议 chmod 600" % mode)
    with open(p, "r", encoding="utf-8") as f:
        return f.read()


def mask(key: str) -> str:
    if not key:
        return "(空)"
    tail = key[-4:] if len(key) >= 8 else ""
    return "%s****%s(len=%d)" % (key[:4], tail, len(key)) if tail else "****(len=%d)" % len(key)


def resolve(cfg: dict) -> tuple[str, str, dict]:
    prov = cfg.get("provider", "custom")
    preset = PROVIDERS.get(prov, PROVIDERS["custom"])
    base = (cfg.get("base_url") or preset["base_url"]).rstrip("/")
    if not base:
        raise ValueError("provider=%s 需要显式 --base-url（如 azure / oneapi 自建网关）" % prov)
    return base, preset["hdr"], preset


# ---------------------------------------------------------------- HTTP

def http_post(url: str, hdr_name: str, key: str, payload: dict, timeout: int) -> tuple[int, str, float]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "ir-hunter-modelcfg/0.1"}
    if key:
        headers[hdr_name] = key if hdr_name == "api-key" else "Bearer " + key
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace"), time.time() - t0
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), time.time() - t0
    except Exception as e:
        note = "%s: %s" % (type(e).__name__, e)
        return 0, json.dumps({"_net": note}, ensure_ascii=False), time.time() - t0


def chat(base: str, hdr: str, key: str, model: str, messages: list, timeout: int,
         max_tokens: int = 64, tools: list | None = None) -> tuple[int, dict, float, str]:
    url = base + "/chat/completions"
    payload = {"model": model, "messages": messages,
               "max_tokens": max_tokens, "temperature": 0}
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    code, body, dt = http_post(url, hdr, key, payload, timeout)
    # ★ 2026-12-13 实测：kimi-k3 对 temperature 只接受 1，写死 0 会 400。
    #   不为少数家改全局默认行为：只在被拒时用 1 重试一次。
    if code == 400 and "temperature" in (body or "").lower():
        payload["temperature"] = 1
        code, body, dt = http_post(url, hdr, key, payload, timeout)
    try:
        js = json.loads(body)
    except Exception:
        js = {"_raw": body[:400]}
    return code, js, dt, body


def err_snippet(js: dict, body: str) -> str:
    if isinstance(js.get("_net"), str):
        return "网络层：" + js["_net"][:180]
    if isinstance(js.get("error"), dict):
        return str(js["error"].get("message") or js["error"])[:200]
    if "error" in js and isinstance(js["error"], str):
        return js["error"][:200]
    return body[:200].replace("\n", " ")


def msg_content(js: dict) -> str:
    try:
        m = js["choices"][0]["message"] or {}
    except Exception:
        return ""
    # ★ 2026-12-13：推理型模型（glm-5.3 / sensenova-6.8-flash 等）在预算小时
    #   把内容放在 reasoning_content，content 为空 —— 原来直接当「连通失败」。
    return (m.get("content") or m.get("reasoning_content") or "")


# ---------------------------------------------------------------- 能力自检

TOOLS = [{
    "type": "function",
    "function": {
        "name": "probe_echo",
        "description": "回显一个字符串；仅用于能力探测。",
        "parameters": {
            "type": "object",
            "properties": {"v": {"type": "string", "description": "要回显的值"}},
            "required": ["v"],
        },
    },
}]


def parse_strict_json_reply(txt: str):
    """v1.5.41：严格 JSON 自检的回包容错解析（推理模型可能带 ``` 围栏或前后解释）。

    顺序：原样 → 去 ``` 围栏（可带 json 标注）→ 第一个 { 到最后一个 } 的子串。
    都失败返回 None。
    """
    t = (txt or "").strip()
    cands = [t]
    if "```" in t:
        seg = t.split("```")
        if len(seg) >= 2:
            body = seg[1].strip()
            if body[:4].lower() == "json":
                body = body[4:].strip()
            cands.append(body)
    i, j = t.find("{"), t.rfind("}")
    if i >= 0 and j > i:
        cands.append(t[i:j + 1])
    for c in cands:
        c = (c or "").strip()
        if not c:
            continue
        try:
            return json.loads(c)
        except Exception:  # noqa: BLE001
            continue
    return None


def probe_items(cfg: dict, key: str, deep: bool) -> list[tuple[str, bool, str]]:
    base, hdr, _ = resolve(cfg)
    model = cfg["model"]
    to = int(cfg.get("timeout_s", 120))
    out: list[tuple[str, bool, str]] = []

    # ★ 2026-12-13：16 token 对推理型模型不够（先想后答），抬到 512
    code, js, dt, body = chat(base, hdr, key, model,
                              [{"role": "user", "content": "只回复两个字符：OK"}],
                              to, max_tokens=512)
    ok = code == 200 and "OK" in msg_content(js).upper()
    out.append(("P1 连通与鉴权", ok, "%d · %.1fs%s" % (code, dt, "" if ok else " · " + err_snippet(js, body))))
    if not ok:
        # 连通都没过就别往下测：否则 P2/P3 会各报一条「非严格 JSON」「未产生 tool_calls」，
        # 把「网络不通」误读成「模型能力不足」——方向反了。
        out.append(("P2 严格 JSON 输出", False, "未测（P1 未通过）"))
        out.append(("P3 工具调用", False, "未测（P1 未通过）"))
        if deep:
            out.append(("P4 长上下文（约 8k token）", False, "未测（P1 未通过）"))
        return out

    # v1.5.41：max_tokens 64 对推理模型不够——实测 kimi-k3 64 token 里 56 个用于推理，
    #   finish_reason=length，content 只剩 '{"ok":true,"' 被截断 → 误报「P2 偶发 FAIL」。
    #   给足预算 512，并用 parse_strict_json_reply 容忍 ``` 围栏 / 前后解释文字。
    code, js, dt, body = chat(base, hdr, key, model,
                              [{"role": "user",
                                "content": '只输出一行严格 JSON，不要代码块、不要解释：{"ok":true,"n":3}'}],
                              to, max_tokens=512)
    txt = msg_content(js).strip()
    parsed = parse_strict_json_reply(txt)
    fin = ""
    try:
        fin = str((js.get("choices") or [{}])[0].get("finish_reason") or "")
    except Exception:  # noqa: BLE001
        fin = ""
    if parsed is not None:
        ok2 = isinstance(parsed, dict) and parsed.get("ok") is True and parsed.get("n") == 3
        note2 = "严格 JSON 可解析" if ok2 else "JSON 可解析但字段不符：%s" % txt[:60]
    else:
        ok2 = False
        note2 = "非严格 JSON：%s" % txt[:60].replace("\n", " ")
        if fin == "length":
            note2 += "（finish_reason=length：输出被 max_tokens 截断，推理模型需更大预算）"
    out.append(("P2 严格 JSON 输出", ok2, note2))

    code, js, dt, body = chat(base, hdr, key, model,
                              [{"role": "user", "content": '调用工具 probe_echo，参数 v="ok"。'}],
                              to, max_tokens=512, tools=TOOLS)
    calls = []
    try:
        calls = js["choices"][0]["message"].get("tool_calls") or []
    except Exception:
        pass
    ok3 = any((c.get("function") or {}).get("name") == "probe_echo" for c in calls)
    out.append(("P3 工具调用", ok3,
                "命中 tool_calls" if ok3 else "未产生 tool_calls ⇒ 须走 prompted-JSON 降级臂"))

    if deep:
        filler = ("这是一段用于长度探测的填充文本，不含答案。\n" * 300)
        needle = "第 7 号结论：端口 4444 回连。"
        q = filler + needle + "\n\n只回答：第 7 号结论里的端口号，四位数字，不要别的。"
        code, js, dt, body = chat(base, hdr, key, model, [{"role": "user", "content": q}],
                                  max(120, to), max_tokens=256)
        txt4 = msg_content(js)
        ok4 = code == 200 and "4444" in txt4
        out.append(("P4 长上下文（约 8k token）", ok4,
                    "%d · %.1fs · 命中=%s" % (code, dt, ok4)))
    return out


def fingerprint(items: list[tuple[str, bool, str]]) -> str:
    s = "|".join("%s:%d" % (n.split(" ")[0], 1 if ok else 0) for n, ok, _ in items)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------- 子命令

def cmd_set(a) -> int:
    d = cfg_dir(a.config_dir)
    prov = a.provider
    if prov not in PROVIDERS:
        print("未知 provider：%s\n可选：%s" % (prov, " / ".join(PROVIDERS)), file=sys.stderr)
        return 4
    preset = PROVIDERS[prov]
    base = (a.base_url or preset["base_url"]).rstrip("/")
    if not base:
        print("provider=%s 必须显式给 --base-url" % prov, file=sys.stderr)
        return 4
    cfg = load_cfg(d)
    cfg.update({"version": 1, "provider": prov, "base_url": base, "model": a.model,
                "temperature": a.temperature, "max_tokens": a.max_tokens,
                "timeout_s": a.timeout, "key_ref": KEY_NAME if preset["key_required"] else "(可选)",
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S")})

    key = a.api_key or os.environ.get("IR_MODEL_KEY") or ""
    if not key and preset["key_required"] and not a.no_key:
        if sys.stdin.isatty():
            key = getpass.getpass("API Key（不回显）：")
        else:
            print("非交互环境：请用 --api-key 或环境变量 IR_MODEL_KEY 提供（本原型不落明文）",
                  file=sys.stderr)
            return 4
    if key:
        if not IS_WIN:
            print("非 Windows 平台无 DPAPI：拒绝落盘密钥。请改用环境变量 IR_MODEL_KEY。",
                  file=sys.stderr)
            return 3
        cfg["key_store"] = save_key(d, key)
    elif "key_store" not in cfg:
        cfg["key_store"] = "(未设置)"
    save_cfg(d, cfg)
    print("已写入：%s" % cfg_path(d))
    print("  provider=%s  base_url=%s  model=%s" % (prov, base, a.model))
    print("  密钥：%s  %s" % (cfg["key_store"], mask(key) if key else "(未提供)"))
    return 0


def cmd_show(a) -> int:
    d = cfg_dir(a.config_dir)
    cfg = load_cfg(d)
    if not cfg:
        print("未配置：%s 不存在。先跑 set。" % cfg_path(d), file=sys.stderr)
        return 2
    key = ""
    try:
        key = load_key(d)
    except OSError as e:
        key = ""
        cfg["key_store"] = "(解密失败：%s)" % e
    print("配置文件  %s" % cfg_path(d))
    print("密钥文件  %s" % key_path(d))
    for k in ("provider", "base_url", "model", "temperature", "max_tokens", "timeout_s",
              "key_store", "updated_at", "capabilities", "fingerprint"):
        if k in cfg:
            print("  %-14s %s" % (k, cfg[k]))
    print("  %-14s %s" % ("api_key", mask(key)))
    return 0


def cmd_test(a) -> int:
    d = cfg_dir(a.config_dir)
    cfg = load_cfg(d)
    if not cfg:
        print("未配置", file=sys.stderr)
        return 2
    key = load_key(d)
    base, hdr, _ = resolve(cfg)
    code, js, dt, body = chat(base, hdr, key, cfg["model"],
                              [{"role": "user", "content": "只回复：OK"}],
                              int(cfg.get("timeout_s", 120)), max_tokens=8)
    if code == 200:
        print("连通 OK · %d · %.2fs · model=%s" % (code, dt, js.get("model", cfg["model"])))
        return 0
    print("连通失败 · %d · %.2fs" % (code, dt), file=sys.stderr)
    print("  %s" % err_snippet(js, body), file=sys.stderr)
    print("  排查：base_url 是否含 /v1 · 密钥是否有效 · 该模型是否在该账号可见", file=sys.stderr)
    return 1


def cmd_probe(a) -> int:
    d = cfg_dir(a.config_dir)
    cfg = load_cfg(d)
    if not cfg:
        print("未配置", file=sys.stderr)
        return 2
    key = load_key(d)
    print("=" * 62)
    print("模型能力自检 · provider=%s model=%s" % (cfg.get("provider"), cfg.get("model")))
    print("=" * 62)
    items = probe_items(cfg, key, a.deep)
    for name, ok, note in items:
        print("  [%s] %-22s %s" % ("PASS" if ok else "FAIL", name, note))
    fp = fingerprint(items)
    hard = [n for n, ok, note in items if not ok and n.startswith(("P1", "P2")) and "未测" not in note]
    caps = {n.split(" ")[0]: ("1" if ok else "0") for n, ok, _ in items}
    cfg["capabilities"] = caps
    cfg["fingerprint"] = fp
    save_cfg(d, cfg)
    print("-" * 62)
    if hard:
        print("⇒ 不可用：%s 未通过，不得开工。" % "、".join(hard))
        return 1
    no_tool = any(n.startswith("P3") and not ok for n, ok, _ in items)
    print("⇒ 可用%s · 能力指纹 %s" % ("（工具调用降级臂）" if no_tool else "（原生工具调用）", fp))
    if no_tool:
        print("   ★ 该模型不产生 tool_calls ⇒ 编排层必须走 prompted-JSON 协议，且报告须声明降级。")
    return 0


def cmd_clear(a) -> int:
    d = cfg_dir(a.config_dir)
    n = 0
    for p in (cfg_path(d), key_path(d)):
        if os.path.exists(p):
            os.remove(p)
            n += 1
    print("已删除 %d 个文件（%s）" % (n, d))
    return 0


def cmd_selftest(a) -> int:
    """不需要网络、不需要真实密钥，验证配置层自身。"""
    import tempfile
    d = tempfile.mkdtemp(prefix="ircfg_selftest_")
    secret = "sk-selftest-0123456789abcdef"
    res = []

    if not IS_WIN:
        print("[SKIP] 非 Windows，DPAPI 不可用（本原型在该平台拒绝落盘密钥）")
        return 0

    blob = dpapi_protect(secret.encode())
    res.append(("S1 DPAPI 往返", dpapi_unprotect(blob).decode() == secret, "%d B 密文" % len(blob)))
    res.append(("S2 密文不含明文", secret.encode() not in blob, "字节级检查"))

    store = save_key(d, secret)
    cfg = {"version": 1, "provider": "deepseek", "base_url": "https://api.deepseek.com/v1",
           "model": "deepseek-chat", "key_ref": KEY_NAME, "key_store": store}
    save_cfg(d, cfg)
    back = load_cfg(d)
    res.append(("S3 配置读回一致", back == cfg, "%s" % os.path.basename(cfg_path(d))))
    res.append(("S4 json 内无密钥", secret not in open(cfg_path(d), encoding="utf-8").read(),
                "全文检索"))
    res.append(("S5 密钥可解回", load_key(d) == secret, "掩码=%s" % mask(load_key(d))))

    leaked = []
    for fn in os.listdir(d):
        with open(os.path.join(d, fn), "rb") as f:
            if secret.encode() in f.read():
                leaked.append(fn)
    res.append(("S6 目录内无明文泄漏", not leaked, "扫描 %d 个文件" % len(os.listdir(d))))

    print("=" * 62)
    print("配置层自证（无网络）")
    print("=" * 62)
    for name, ok, note in res:
        print("  [%s] %-18s %s" % ("PASS" if ok else "FAIL", name, note))
    fp = hashlib.sha256("|".join("%d" % (1 if ok else 0) for _, ok, _ in res).encode()).hexdigest()[:12]
    bad = [n for n, ok, _ in res if not ok]
    print("-" * 62)
    print("⇒ %s · 自证指纹 %s" % ("全部通过（%d/%d）" % (len(res) - len(bad), len(res)) if not bad else "失败 " + "、".join(bad), fp))
    return 0 if not bad else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="模型 API 配置层（原型）")
    ap.add_argument("--config-dir", default=None, help="覆盖配置目录（默认 %%APPDATA%%/IR-Hunter）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("set", help="写入配置（密钥走 DPAPI）")
    p.add_argument("--provider", default="deepseek", choices=list(PROVIDERS))
    p.add_argument("--base-url", default="")
    p.add_argument("--model", default="deepseek-chat")
    p.add_argument("--api-key", default="")
    p.add_argument("--no-key", action="store_true")
    p.add_argument("--temperature", type=float, default=0.2)
    p.add_argument("--max-tokens", type=int, default=4096)
    p.add_argument("--timeout", type=int, default=120)
    p.set_defaults(func=cmd_set)

    p = sub.add_parser("show", help="显示配置（密钥掩码）")
    p.set_defaults(func=cmd_show)
    p = sub.add_parser("test", help="单次连通性")
    p.set_defaults(func=cmd_test)
    p = sub.add_parser("probe", help="能力自检")
    p.add_argument("--deep", action="store_true", help="追加长上下文探测")
    p.set_defaults(func=cmd_probe)
    p = sub.add_parser("clear", help="删除配置与密钥")
    p.set_defaults(func=cmd_clear)
    p = sub.add_parser("selftest", help="配置层自证（无网络）")
    p.set_defaults(func=cmd_selftest)

    a = ap.parse_args()
    try:
        return a.func(a)
    except ValueError as e:
        print("参数错误：%s" % e, file=sys.stderr)
        return 4
    except OSError as e:
        print("环境错误：%s" % e, file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
