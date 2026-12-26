#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
auth_layer.py — 多用户 B 形态鉴权层（零第三方依赖，纯标准库）

设计依据：docs/_设计_多用户B形态技术方案_20261210.md（IR-HUNTER-ARCH-005）
职责：账号存储 / 口令哈希 / 会话 / CSRF / 登录限速 / 权限矩阵 / 案件 ACL / 审计哈希链。
与案件数据（_cases/）完全解耦，数据存 app/_auth/。

安全边界（S1-S10）：
  S1 口令 scrypt+随机盐+compare_digest，永不明文落盘
  S2 会话 HttpOnly SameSite=Strict
  S3 写操作需 CSRF token + Origin 校验
  S4 同 IP 5 次失败锁 15 分钟
  S6 案件 ACL 越权返回 403
  S7 审计哈希链不可篡改
  S10 登录成功更换 session id

模式开关：auth_enabled（False=单机兼容，全部放行；True=开启鉴权）。
默认关时本模块不做任何 _auth/ 读写，现有调用零影响。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from abc import ABC, abstractmethod

# ── 角色 / 权限矩阵（§3.1 §3.2）─────────────────────────────────────
ROLES = ("admin", "case_owner", "analyst", "viewer", "auditor")

# 权限点
PERM_CREATE = "create_case"        # 创建案件
PERM_VIEW = "view"                 # 查看案件
PERM_FLOW = "state_flow"           # 状态流转
PERM_SUBMIT = "submit_report"      # 提交结论
PERM_EXPORT = "export_report"      # 导出报告
PERM_USER = "user_manage"          # 用户管理
PERM_AUDIT = "audit_view"          # 审计查看/导出
PERM_MODEL = "model_config"        # 模型配置
PERM_INGEST = "ingest"             # SOAR 告警接入（入站）

# 角色 → 权限点集（全局级；案件级由 ACL 再细化）
ROLE_PERMS = {
    "admin": set(PERM for PERM in (
        PERM_CREATE, PERM_VIEW, PERM_FLOW, PERM_SUBMIT, PERM_EXPORT,
        PERM_USER, PERM_AUDIT, PERM_MODEL)),
    "case_owner": {PERM_CREATE, PERM_VIEW, PERM_FLOW, PERM_SUBMIT, PERM_EXPORT},
    "analyst": {PERM_VIEW, PERM_FLOW, PERM_SUBMIT, PERM_EXPORT},
    "viewer": {PERM_VIEW, PERM_EXPORT},
    "auditor": {PERM_AUDIT},
    # SOAR 告警接入：只投告警 + 读自己投的案件状态（见 _v1_case_acl 的 ingest 分支）
    "ingest": {PERM_INGEST},
}

# 角色中文名（供 API 展示）
ROLE_LABEL = {
    "admin": "管理员",
    "case_owner": "案件负责人",
    "analyst": "分析师",
    "viewer": "只读",
    "auditor": "审计员",
    "ingest": "告警接入",
}

# 状态流转权限：analyst 不可动终态
FINAL_STATES = ("已结案",)
# 案件内角色级别（ACL 判断）
ACL_LEVEL = {"owner": 3, "member": 2, "viewer": 1, "": 0}


# ── 登录验证码字形（v1.6.2：5×7 点阵 → <rect>，不含 <text>，不把答案以文本节点暴露在 SVG 里）──
_CAPTCHA_GLYPHS = {
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
    "B": ("11110", "10001", "10001", "11110", "10001", "10001", "11110"),
    "C": ("01111", "10000", "10000", "10000", "10000", "10000", "01111"),
    "D": ("11110", "10001", "10001", "10001", "10001", "10001", "11110"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "G": ("01111", "10000", "10000", "10111", "10001", "10001", "01111"),
    "H": ("10001", "10001", "10001", "11111", "10001", "10001", "10001"),
    "J": ("00111", "00010", "00010", "00010", "00010", "10010", "01100"),
    "K": ("10001", "10010", "10100", "11000", "10100", "10010", "10001"),
    "L": ("10000", "10000", "10000", "10000", "10000", "10000", "11111"),
    "M": ("10001", "11011", "10101", "10101", "10001", "10001", "10001"),
    "N": ("10001", "11001", "10101", "10101", "10011", "10001", "10001"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "Q": ("01110", "10001", "10001", "10001", "10101", "10010", "01101"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "U": ("10001", "10001", "10001", "10001", "10001", "10001", "01110"),
    "V": ("10001", "10001", "10001", "10001", "10001", "01010", "00100"),
    "W": ("10001", "10001", "10001", "10101", "10101", "11011", "10001"),
    "X": ("10001", "10001", "01010", "00100", "01010", "10001", "10001"),
    "Y": ("10001", "10001", "01010", "00100", "00100", "00100", "00100"),
    "Z": ("11111", "00001", "00010", "00100", "01000", "10000", "11111"),
    "2": ("01110", "10001", "00001", "00010", "00100", "01000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("01110", "10000", "10000", "11110", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00001", "01110"),
}

# ── 口令哈希（§1.3，S1）─────────────────────────────────────────────
SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN = 16384, 8, 1, 32


def hash_password(password: str, salt: bytes | None = None) -> dict:
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                        n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_DKLEN)
    return {"algo": "scrypt", "salt": salt.hex(), "hash": dk.hex(),
            "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}


def verify_password(password: str, rec: dict) -> bool:
    try:
        dk = hashlib.scrypt(password.encode("utf-8"),
                            salt=bytes.fromhex(rec["salt"]),
                            n=int(rec["n"]), r=int(rec["r"]), p=int(rec["p"]),
                            dklen=SCRYPT_DKLEN)
        return secrets.compare_digest(dk.hex(), rec["hash"])
    except (KeyError, ValueError, TypeError):
        return False


# ── 存储层抽象（§2.3，为 C 形态预留）───────────────────────────────
class AuthStore(ABC):
    @abstractmethod
    def get_user(self, name: str) -> dict | None: ...
    @abstractmethod
    def list_users(self) -> list[dict]: ...
    @abstractmethod
    def upsert_user(self, rec: dict) -> None: ...
    @abstractmethod
    def get_case_acl(self, case_id: str) -> dict: ...
    @abstractmethod
    def set_case_acl(self, case_id: str, acl: dict) -> None: ...
    @abstractmethod
    def append_audit(self, entry: dict) -> dict: ...
    @abstractmethod
    def read_audit(self, limit: int | None = None) -> list[dict]: ...


# ── JSON 存储实现（B 形态，A2）──────────────────────────────────────
class JsonStore(AuthStore):
    def __init__(self, auth_dir: str):
        self.auth_dir = auth_dir
        self.lock = threading.RLock()
        self.users_path = os.path.join(auth_dir, "users.json")
        self.acl_path = os.path.join(auth_dir, "case_acl.json")
        self.audit_log = os.path.join(auth_dir, "audit.log")
        self.audit_hash = os.path.join(auth_dir, "audit.hash")

    # ── 通用 JSON 读写 ──
    def _read(self, path: str, default):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def _write(self, path: str, obj) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)

    # ── 用户 ──
    def get_user(self, name: str) -> dict | None:
        with self.lock:
            users = self._read(self.users_path, {})
            u = users.get(name)
            return dict(u) if u else None

    def list_users(self) -> list[dict]:
        with self.lock:
            users = self._read(self.users_path, {})
            return [dict(u, username=n) for n, u in users.items()]

    def upsert_user(self, rec: dict) -> None:
        with self.lock:
            users = self._read(self.users_path, {})
            users[rec["username"]] = {k: v for k, v in rec.items() if k != "username"}
            self._write(self.users_path, users)

    def delete_user(self, name: str) -> bool:
        with self.lock:
            users = self._read(self.users_path, {})
            if name in users:
                del users[name]
                self._write(self.users_path, users)
                return True
            return False

    # ── 案件 ACL ──
    def get_case_acl(self, case_id: str) -> dict:
        with self.lock:
            acl = self._read(self.acl_path, {})
            return dict(acl.get(case_id, {})) if case_id in acl else {}

    def set_case_acl(self, case_id: str, acl: dict) -> None:
        with self.lock:
            all_acl = self._read(self.acl_path, {})
            all_acl[case_id] = acl
            self._write(self.acl_path, all_acl)

    def list_acl(self) -> dict:
        with self.lock:
            return self._read(self.acl_path, {})

    # ── 审计（追加写 + 哈希链，§5.2，S7）──
    def _read_last_hash(self) -> str:
        try:
            with open(self.audit_hash, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
                return lines[-1] if lines else ""
        except OSError:
            return ""

    def append_audit(self, entry: dict) -> dict:
        with self.lock:
            prev = self._read_last_hash()
            payload = json.dumps(entry, sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()
            rec = dict(entry, prev=prev, hash=h)
            os.makedirs(self.auth_dir, exist_ok=True)
            with open(self.audit_log, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            with open(self.audit_hash, "a", encoding="utf-8", newline="\n") as f:
                f.write(h + "\n")
            return rec

    def read_audit(self, limit: int | None = None) -> list[dict]:
        with self.lock:
            try:
                with open(self.audit_log, "r", encoding="utf-8") as f:
                    rows = [json.loads(l) for l in f if l.strip()]
            except (OSError, ValueError):
                rows = []
            if limit and len(rows) > limit:
                rows = rows[-limit:]
            return rows

    def verify_audit(self) -> dict:
        """重放审计链校验 hash（S7）。返回 {ok, first_bad_index|None, total}。"""
        with self.lock:
            try:
                with open(self.audit_log, "r", encoding="utf-8") as f:
                    rows = [json.loads(l) for l in f if l.strip()]
            except (OSError, ValueError):
                rows = []
            prev = ""
            for i, r in enumerate(rows):
                payload = json.dumps({k: v for k, v in r.items()
                                      if k not in ("prev", "hash")},
                                     sort_keys=True, ensure_ascii=False)
                expect = hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()
                if r.get("prev", "") != prev or r.get("hash") != expect:
                    return {"ok": False, "first_bad_index": i, "total": len(rows)}
                prev = r["hash"]
            return {"ok": True, "first_bad_index": None, "total": len(rows)}


# ── 鉴权层外观（供 Handler 调用）───────────────────────────────────
class AuthLayer:
    """鉴权层：封装 store + 会话 + 限速 + 权限判定。默认 auth_enabled=False。"""

    def __init__(self, auth_dir: str):
        self.store = JsonStore(auth_dir)
        self.auth_dir = auth_dir
        self.enabled = False
        self.lock = threading.RLock()
        self.sessions_path = os.path.join(auth_dir, "sessions.json")
        self.login_fail_path = os.path.join(auth_dir, "login_fail.json")
        # T-01a：登录接口独立限流窗口（与失败记录分开，防相互污染）
        self.login_rate_path = os.path.join(auth_dir, "login_rate.json")
        # 会话参数（Q-C）
        self.session_idle = 30 * 60        # 无操作 30 分钟
        self.session_max = 8 * 3600        # 绝对 8 小时
        # 限速参数（S4）
        self.fail_threshold = 5
        self.fail_lock_sec = 15 * 60
        # T-01a：登录接口独立限流（10 次/分/IP），与业务 key 限流分开
        self.login_rate_limit = 10       # 次/分钟/IP
        self.login_rate_window = 60      # 秒
        # v1.5.59：登录图形验证码（一次性、内存态，不进磁盘）；自动化实例可显式 IR_HUNTER_CAPTCHA=off
        self.captcha_required = os.environ.get("IR_HUNTER_CAPTCHA", "on").strip().lower() not in ("off", "0", "false", "no")
        self._captchas = {}

    # ── 会话存储（落盘，重启续期，§2.1）──
    def _read_sessions(self) -> dict:
        try:
            with open(self.sessions_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _write_sessions(self, s: dict) -> None:
        os.makedirs(self.auth_dir, exist_ok=True)
        with open(self.sessions_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(s, f, ensure_ascii=False, indent=2)

    def _new_sid(self) -> str:
        return secrets.token_urlsafe(32)

    def create_session(self, username: str, role: str) -> dict:
        """登录成功：生成新 sid（S10 防会话固定）+ CSRF token，落盘。"""
        with self.lock:
            s = self._read_sessions()
            now = time.time()
            sid = self._new_sid()
            csrf = secrets.token_urlsafe(24)
            s[sid] = {"user": username, "role": role,
                      "csrf": csrf,
                      "created": now, "last_seen": now,
                      "expire": now + self.session_max}
            self._write_sessions(s)
            return {"sid": sid, "csrf": csrf, **s[sid]}

    def destroy_session(self, sid: str) -> None:
        with self.lock:
            s = self._read_sessions()
            if sid in s:
                del s[sid]
                self._write_sessions(s)

    def get_session(self, sid: str) -> dict | None:
        """校验会话：过期/空闲超时销毁并返回 None；否则刷新 last_seen 续期。"""
        if not sid:
            return None
        with self.lock:
            s = self._read_sessions()
            rec = s.get(sid)
            if not rec:
                return None
            now = time.time()
            if now > rec.get("expire", 0) or now - rec.get("last_seen", 0) > self.session_idle:
                del s[sid]
                self._write_sessions(s)
                return None
            rec["last_seen"] = now
            s[sid] = rec
            self._write_sessions(s)
            return {"user": rec["user"], "role": rec["role"]}

    # ── 登录失败限速（S4）──
    def _read_fails(self) -> dict:
        try:
            with open(self.login_fail_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _write_fails(self, d: dict) -> None:
        os.makedirs(self.auth_dir, exist_ok=True)
        with open(self.login_fail_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(d, f, ensure_ascii=False, indent=2)

    def is_locked(self, ip: str) -> bool:
        fails = self._read_fails().get(ip, [])
        if not fails:
            return False
        recent = [t for t in fails if time.time() - t < self.fail_lock_sec]
        return len(recent) >= self.fail_threshold

    def record_fail(self, ip: str) -> int:
        """记录一次失败，返回当前连续失败次数。"""
        with self.lock:
            d = self._read_fails()
            now = time.time()
            lst = [t for t in d.get(ip, []) if now - t < self.fail_lock_sec]
            lst.append(now)
            d[ip] = lst
            self._write_fails(d)
            return len(lst)

    def clear_fail(self, ip: str) -> None:
        with self.lock:
            d = self._read_fails()
            if ip in d:
                del d[ip]
                self._write_fails(d)

    # ── 登录接口独立限流（T-01a：10 次/分/IP，与业务 key 限流分开）──
    def _read_login_rate(self) -> dict:
        try:
            with open(self.login_rate_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _write_login_rate(self, d: dict) -> None:
        os.makedirs(self.auth_dir, exist_ok=True)
        with open(self.login_rate_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(d, f, ensure_ascii=False, indent=2)

    def login_rate_check(self, ip: str) -> tuple[bool, int]:
        """60 秒滑动窗口登录限流。返回 (ok, retry_after_seconds)。
        用独立文件 login_rate.json，与登录失败记录（login_fail.json）分开。"""
        import time as _t
        now = _t.time()
        with self.lock:
            d = self._read_login_rate()
            win = [ts for ts in d.get(ip, []) if now - ts < self.login_rate_window]
            if len(win) >= self.login_rate_limit:
                oldest = min(win) if win else now
                retry = max(1, int(self.login_rate_window - (now - oldest)) + 1)
                return False, retry
            win.append(now)
            d[ip] = win
            self._write_login_rate(d)
            return True, 0

    # ── 登录图形验证码（v1.5.59；一次性、120 秒有效、内存态）──
    def _captcha_clean(self, now: float) -> None:
        c = getattr(self, "_captchas", None)
        if c is None:
            self._captchas = {}
            return
        for k in [k for k, v in c.items() if now - v.get("at", 0) > 600]:
            del c[k]

    def issue_captcha(self, ttl: int = 120) -> dict:
        import random as _random
        now = time.time()
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        code = "".join(secrets.choice(alphabet) for _ in range(4))
        cid = secrets.token_urlsafe(12)
        with self.lock:
            self._captcha_clean(now)
            self._captchas[cid] = {"code": code, "at": now, "ttl": ttl}
        rnd = _random.SystemRandom()
        w, h = 132, 44
        parts = ["<svg xmlns='http://www.w3.org/2000/svg' width='%d' height='%d' viewBox='0 0 %d %d'>" % (w, h, w, h),
                 "<rect width='100%' height='100%' fill='#0b1a33'/>"]
        for _ in range(5):
            parts.append("<line x1='%d' y1='%d' x2='%d' y2='%d' stroke='#2f5a9a' stroke-opacity='.65' stroke-width='1'/>"
                         % (rnd.randint(0, 20), rnd.randint(4, h - 4), rnd.randint(w - 20, w), rnd.randint(4, h - 4)))
        for _ in range(22):
            parts.append("<circle cx='%d' cy='%d' r='1' fill='#5d86c8' fill-opacity='.6'/>"
                         % (rnd.randint(0, w), rnd.randint(0, h)))
        colors = ["#7dd3fc", "#93c5fd", "#f0abfc", "#fde68a", "#86efac"]
        glyphs = _CAPTCHA_GLYPHS
        for i, ch in enumerate(code):
            rows = glyphs.get(ch) or glyphs["9"]
            gx = 12 + i * 29 + rnd.randint(-1, 1)
            gy = 10 + rnd.randint(-2, 2)
            rot = rnd.randint(-14, 14)
            skew = rnd.randint(-7, 7)
            col = colors[i % len(colors)]
            parts.append("<g transform='translate(%d %d) rotate(%d 7.5 10.5) skewX(%d)'>" % (gx, gy, rot, skew))
            for ry, row in enumerate(rows):
                for cx, on in enumerate(row):
                    if on == "1":
                        parts.append("<rect x='%d' y='%d' width='3' height='3' rx='0.6' fill='%s'/>"
                                     % (cx * 3, ry * 3, col))
            parts.append("</g>")
        for _ in range(2):
            parts.append("<line x1='%d' y1='%d' x2='%d' y2='%d' stroke='#5d86c8' stroke-opacity='.28' stroke-width='1'/>"
                         % (rnd.randint(0, 30), rnd.randint(6, h - 6), rnd.randint(w - 30, w), rnd.randint(6, h - 6)))
        parts.append("</svg>")
        out = {"id": cid, "svg": "".join(parts), "ttl": ttl, "width": w, "height": h,
               "required": bool(getattr(self, "captcha_required", True))}
        # 仅自动化测试实例可设 IR_HUNTER_CAPTCHA_TEST_ANSWER=1 回传本题答案；生产禁止设置
        if os.environ.get("IR_HUNTER_CAPTCHA_TEST_ANSWER") == "1":
            out["answer"] = code
        return out

    def verify_captcha(self, cid: str, text: str) -> tuple[bool, str]:
        """一次性验证。返回 (ok, code)，code: ok/expired/invalid。"""
        now = time.time()
        cid = str(cid or "")
        with self.lock:
            self._captcha_clean(now)
            rec = self._captchas.pop(cid, None)
        if not rec:
            return False, "expired"
        if now - rec.get("at", 0) > rec.get("ttl", 120):
            return False, "expired"
        if str(text or "").strip().upper() != rec.get("code", ""):
            return False, "invalid"
        return True, "ok"

    # ── 用户管理 ──
    def user_exists(self, name: str) -> bool:
        return self.store.get_user(name) is not None

    def create_user(self, username: str, password: str, role: str) -> tuple[bool, str]:
        if not username or not password:
            return False, "用户名与口令必填"
        if role not in ROLES:
            return False, "未知角色「%s」，合法值：%s" % (role, "/".join(ROLES))
        if len(password) < 8:            # Q-D：≥8 位
            return False, "口令至少 8 位"
        if self.user_exists(username):
            return False, "用户「%s」已存在" % username
        rec = {"username": username, "role": role,
               "hash_rec": hash_password(password),
               "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
               "last_login": "", "disabled": False}
        self.store.upsert_user(rec)
        return True, ""

    def set_user_role(self, username: str, role: str) -> tuple[bool, str]:
        u = self.store.get_user(username)
        if not u:
            return False, "用户不存在"
        if role not in ROLES:
            return False, "未知角色"
        u["role"] = role
        self.store.upsert_user(dict(u, username=username))
        return True, ""

    def set_user_disabled(self, username: str, disabled: bool) -> tuple[bool, str]:
        u = self.store.get_user(username)
        if not u:
            return False, "用户不存在"
        u["disabled"] = bool(disabled)
        self.store.upsert_user(dict(u, username=username))
        return True, ""

    def reset_password(self, username: str, new_password: str) -> tuple[bool, str]:
        u = self.store.get_user(username)
        if not u:
            return False, "用户不存在"
        if len(new_password) < 8:
            return False, "口令至少 8 位"
        u["hash_rec"] = hash_password(new_password)
        self.store.upsert_user(dict(u, username=username))
        return True, ""

    # ── 登录 ──
    def authenticate(self, username: str, password: str, ip: str) -> tuple[bool, str, dict | None]:
        """返回 (ok, err, session|None)。限速在调用方先查 is_locked。"""
        u = self.store.get_user(username)
        if not u or u.get("disabled"):
            self.record_fail(ip)
            return False, "用户名或口令错误", None
        if not verify_password(password, u.get("hash_rec") or {}):
            self.record_fail(ip)
            return False, "用户名或口令错误", None
        self.clear_fail(ip)
        # 更新 last_login
        u["last_login"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        self.store.upsert_user(dict(u, username=username))
        sess = self.create_session(username, u["role"])
        return True, "", sess

    # ── 权限判定（§3.3 §4.1）──
    def perms_of(self, role: str) -> set:
        return set(ROLE_PERMS.get(role, set()))

    def role_has(self, role: str, perm: str) -> bool:
        return perm in ROLE_PERMS.get(role, set())

    def _acl_level(self, case_id: str, username: str, role: str) -> int:
        """返回用户在案件内的级别：owner=3/member=2/viewer=1/无=0。admin 全局最高。"""
        if role == "admin":
            return 3
        acl = self.store.get_case_acl(case_id)
        if acl.get("owner") == username:
            return 3
        if username in acl.get("members", []):
            return 2
        if username in acl.get("viewers", []):
            return 1
        return 0

    def can_view(self, case_id: str, username: str, role: str) -> bool:
        if role == "admin":
            return True
        if role == "auditor":
            return True          # 审计员可看元数据（§3.2）
        # 无 ACL 老案件（§3.3）：其他角色只读可看，防老数据锁死
        if not self.store.get_case_acl(case_id):
            return role in ("case_owner", "analyst", "viewer")
        return self._acl_level(case_id, username, role) >= 1

    def can_write_case(self, case_id: str, username: str, role: str) -> bool:
        if role == "admin":
            return True
        return self._acl_level(case_id, username, role) >= 2

    def can_flow(self, case_id: str, username: str, role: str, cur_state: str = "") -> bool:
        if role == "admin":
            return True
        if role not in ("case_owner", "analyst"):
            return False
        if cur_state in FINAL_STATES:
            return False         # 终态不可流转（analyst）
        return self._acl_level(case_id, username, role) >= 2

    def can_submit(self, case_id: str, username: str, role: str) -> bool:
        if role == "admin":
            return True
        if role not in ("case_owner", "analyst"):
            return False
        return self._acl_level(case_id, username, role) >= 2

    def can_create_case(self, role: str) -> bool:
        return self.role_has(role, PERM_CREATE)

    def can_manage_users(self, role: str) -> bool:
        return self.role_has(role, PERM_USER)

    def can_view_audit(self, role: str) -> bool:
        return self.role_has(role, PERM_AUDIT)

    # ── 审计记录辅助 ──
    def audit(self, who: str, role: str, action: str, target: str,
              before=None, after=None, result="ok", ip="127.0.0.1") -> dict:
        entry = {
            "seq": self._next_seq(),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "who": who, "role": role, "action": action,
            "target": target, "before": before, "after": after,
            "result": result, "ip": ip,
        }
        return self.store.append_audit(entry)

    def _next_seq(self) -> int:
        rows = self.store.read_audit()
        return (rows[-1].get("seq", 0) + 1) if rows else 1

    def read_audit(self, limit: int | None = None) -> list[dict]:
        return self.store.read_audit(limit)

    def verify_audit(self) -> dict:
        return self.store.verify_audit()

    # ── CSRF（S3）──
    def check_csrf(self, sid: str, token: str, origin: str, host: str) -> bool:
        """写操作 CSRF 校验：token 匹配会话 + Origin 同源。失败返回 False。"""
        if not sid or not token:
            return False
        with self.lock:
            s = self._read_sessions()
            rec = s.get(sid)
            if not rec:
                return False
            if rec.get("csrf") != token:
                return False
        if origin:
            # Origin 必须与 Host 同源（回环场景 http://127.0.0.1:<port>）
            if host and host in origin:
                return True
            return False
        return True      # 无 Origin 头（curl/脚本）时降级只校验 token


# ── 模块级单例（Handler 设置）──────────────────────────────────────
# 测试隔离：IR_HUNTER_AUTH_DIR 可覆盖（冒烟/多套配置用），默认 app/_auth。
AUTH_DIR = os.environ.get("IR_HUNTER_AUTH_DIR") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "_auth")
AUTH = AuthLayer(AUTH_DIR)
