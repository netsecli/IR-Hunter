#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
api_keys.py — 第三方 API Key 存储/校验（ARCH-006 §2，sqlite3 纯标准库）
======================================================================
Q-1：auth off 下 /api/v1/* 仍强制 API Key（独立于 session 鉴权）。
Q-2：key 绑定一个角色，继承 ROLE_PERMS[role]，可收窄 scopes。
Q-5：新建 key 默认 role="viewer"（最小权限）。

key 格式：irh_<32hex>（secrets.token_hex(32)）。只存 sha256(key)，
明文仅在创建时返回一次（T1）。库文件沿用 app/_data/irhunter.db
（与 task_store 同一 sqlite3 文件，独立表 api_keys）。

表 api_keys：
  id INTEGER PK AUTOINCREMENT
  key_hash TEXT UNIQUE NOT NULL   -- sha256(key)
  label    TEXT                   -- 用途说明
  role     TEXT NOT NULL          -- admin/case_owner/analyst/viewer/auditor
  scopes   TEXT                   -- JSON 数组（空=角色全权限）
  allowed_cidrs TEXT              -- JSON 数组（CIDR 列表；空/缺失=不限制，向后兼容）
  created_by TEXT                 -- 创建者
  created_at TEXT
  expires_at TEXT                 -- 可空
  revoked_at TEXT                 -- 非空=已吊销
  last_used_at TEXT
"""
import os
import json
import sqlite3
import threading
import hashlib
import secrets
import datetime
import ipaddress

from db_migrate import apply_migrations

DEFAULT_DB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "_data", "irhunter.db")

# schema 迁移（db_migrate）：v1 = 当前建表 SQL 全量快照。
# 建表用 IF NOT EXISTS，因此对已有库是幂等的、不会丢数据；user_version 记录已应用版本。
# 列级补丁（历史上表已存在但缺列）放在 _init_schema 里用 PRAGMA table_info 条件执行，
# 因为 sqlite 不支持 ADD COLUMN IF NOT EXISTS，写进迁移会导致新库重复加列而失败。
API_KEYS_MIGRATIONS = [
    (1, """CREATE TABLE IF NOT EXISTS api_keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_hash TEXT UNIQUE NOT NULL,
        label TEXT,
        role TEXT NOT NULL,
        scopes TEXT,
        allowed_cidrs TEXT,
        created_by TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT,
        revoked_at TEXT,
        last_used_at TEXT
    )"""),
]

# 与 auth_layer 一致的角色（避免循环 import，这里仅校验用）
VALID_ROLES = ("admin", "case_owner", "analyst", "viewer", "auditor", "ingest")


def _utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_key() -> str:
    """生成 irh_<32hex>。"""
    return "irh_" + secrets.token_hex(32)


def hash_key(key: str) -> str:
    """sha256(key) 十六进制。key 是高熵随机，SHA-256 足够（T1）。"""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


class ApiKeyStore:
    """API Key 存储：与 task_store 共用 _data/irhunter.db。"""

    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or os.environ.get(
            "IR_HUNTER_DB") or DEFAULT_DB
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def _init_schema(self) -> None:
        # ★ 迁移先于建表：失败即抛 RuntimeError（事务已回滚），拒绝带着半升级的库启动。
        apply_migrations(self._conn, "api_keys", API_KEYS_MIGRATIONS)
        with self._lock, self._conn:
            # 迁移：旧库补 allowed_cidrs 列（表已存在但无此列时；sqlite 无 ADD COLUMN IF NOT EXISTS）
            cols = {r[1] for r in self._conn.execute(
                "PRAGMA table_info(api_keys)").fetchall()}
            if "allowed_cidrs" not in cols:
                self._conn.execute(
                    "ALTER TABLE api_keys ADD COLUMN allowed_cidrs TEXT")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ── CIDR 白名单（来源网段限制）────────────────────────────────
    @staticmethod
    def validate_cidrs(cidrs) -> tuple[list | None, str | tuple]:
        """校验 CIDR 列表。返回 (规范化列表, "") 或 (None, (字段名, 非法值))。

        空列表/None = 不限制。非法输入返回 (None, ("allowed_cidrs", 首个非法值))，
        供调用方构造带值的报错文案（如「allowed_cidrs 包含无效 CIDR：999.1.1.1/33」）。
        """
        if cidrs is None:
            return [], ""
        if not isinstance(cidrs, list):
            return None, ("allowed_cidrs", cidrs)
        out = []
        for c in cidrs:
            try:
                out.append(str(ipaddress.ip_network(str(c).strip(), strict=False)))
            except ValueError:
                return None, ("allowed_cidrs", str(c))
        return out, ""

    @staticmethod
    def cidr_allows(rec: dict, ip: str) -> bool:
        """key 是否允许来自 ip。空/缺失 CIDR = 不限制（向后兼容）。"""
        cidrs = rec.get("allowed_cidrs")
        if not cidrs:
            return True
        try:
            nets = json.loads(cidrs) if isinstance(cidrs, str) else cidrs
        except (ValueError, TypeError):
            return True
        if not isinstance(nets, list) or not nets:
            return True
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        for n in nets:
            try:
                if addr in ipaddress.ip_network(str(n), strict=False):
                    return True
            except ValueError:
                continue
        return False

    def _serialize_cidrs(self, cidrs) -> str:
        if cidrs is None:
            return ""
        return json.dumps(cidrs, ensure_ascii=False)

    # ── 管理 ──
    def create_key(self, label: str, role: str = "viewer",
                   scopes: list | None = None,
                   allowed_cidrs: list | None = None,
                   created_by: str = "local",
                   expires_at: str | None = None) -> tuple[dict, str]:
        """创建 key。返回 (record, plaintext_key)。record 不含明文。"""
        if role not in VALID_ROLES:
            raise ValueError("未知角色「%s」" % role)
        cidrs, cerr = self.validate_cidrs(allowed_cidrs)
        if cerr:
            _f, _bad = cerr if isinstance(cerr, tuple) else (cerr, "")
            raise ValueError("%s 包含无效 CIDR：%s" % (_f, _bad))
        plain = new_key()
        now = _utcnow()
        rec = {
            "label": label or "",
            "role": role,
            "scopes": json.dumps(scopes or [], ensure_ascii=False),
            "allowed_cidrs": self._serialize_cidrs(cidrs),
            "created_by": created_by,
            "created_at": now,
            "expires_at": expires_at or None,
        }
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO api_keys (key_hash, label, role, scopes, allowed_cidrs, "
                "created_by, created_at, expires_at, revoked_at, last_used_at) "
                "VALUES (?,?,?,?,?,?,?,?,NULL,NULL)",
                (hash_key(plain), rec["label"], rec["role"], rec["scopes"],
                 rec["allowed_cidrs"], rec["created_by"], rec["created_at"],
                 rec["expires_at"]))
            key_id = cur.lastrowid
        rec["id"] = key_id
        return rec, plain

    def get_key_by_hash(self, key_hash: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM api_keys WHERE key_hash=?", (key_hash,)).fetchone()
        return dict(row) if row else None

    def get_key_by_id(self, key_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM api_keys WHERE id=?", (key_id,)).fetchone()
        return dict(row) if row else None

    def list_keys(self) -> list[dict]:
        """列出（不含 key_hash，避免泄露哈希给前端也无不妥——哈希不可逆，但按最小化去掉）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, label, role, scopes, allowed_cidrs, created_by, created_at, "
                "expires_at, revoked_at, last_used_at FROM api_keys "
                "ORDER BY id DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["allowed_cidrs"] = json.loads(d.get("allowed_cidrs") or "[]")
            except (ValueError, TypeError):
                d["allowed_cidrs"] = []
            out.append(d)
        return out

    def revoke_key(self, key_id: int) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                (_utcnow(), key_id))
        return cur.rowcount > 0

    def delete_key(self, key_id: int) -> bool:
        """硬删单条密钥（仅限已吊销，保护有效密钥）。返回是否删除。"""
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM api_keys WHERE id=? AND revoked_at IS NOT NULL",
                (key_id,))
        return cur.rowcount > 0

    def purge_revoked(self) -> int:
        """清空所有已吊销密钥。返回删除条数。"""
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM api_keys WHERE revoked_at IS NOT NULL")
        return cur.rowcount

    def update_key(self, key_id: int, fields: dict) -> dict | None:
        """更新 label/role/scopes/expires_at/allowed_cidrs。返回更新后记录或 None。"""
        if not self.get_key_by_id(key_id):
            return None
        allowed = {k: v for k, v in fields.items()
                   if k in ("label", "role", "scopes", "expires_at",
                            "allowed_cidrs")}
        if not allowed:
            return self.get_key_by_id(key_id)
        if "scopes" in allowed and isinstance(allowed["scopes"], list):
            allowed["scopes"] = json.dumps(allowed["scopes"], ensure_ascii=False)
        if "allowed_cidrs" in allowed:
            cidrs, cerr = self.validate_cidrs(allowed["allowed_cidrs"])
            if cerr:
                _f, _bad = cerr if isinstance(cerr, tuple) else (cerr, "")
                raise ValueError("%s 包含无效 CIDR：%s" % (_f, _bad))
            allowed["allowed_cidrs"] = self._serialize_cidrs(cidrs)
        sets = ", ".join("%s=?" % k for k in allowed)
        args = list(allowed.values()) + [key_id]
        with self._lock, self._conn:
            self._conn.execute("UPDATE api_keys SET %s WHERE id=?" % sets, args)
        return self.get_key_by_id(key_id)

    def touch_last_used(self, key_id: int) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE api_keys SET last_used_at=? WHERE id=?",
                (_utcnow(), key_id))

    # ── 校验 ──
    def validate(self, plain_key: str) -> tuple[dict | None, str]:
        """校验 key：无效/吊销/过期。返回 (record, error) 或 (record, "")。"""
        if not plain_key.startswith("irh_"):
            return None, "invalid_api_key"
        rec = self.get_key_by_hash(hash_key(plain_key))
        if not rec:
            return None, "invalid_api_key"
        if rec.get("revoked_at"):
            return None, "invalid_api_key"
        if rec.get("expires_at"):
            try:
                exp = datetime.datetime.strptime(
                    rec["expires_at"][:19], "%Y-%m-%dT%H:%M:%S")
                now = datetime.datetime.utcnow()
                if exp < now:
                    return None, "invalid_api_key"
            except ValueError:
                pass
        return rec, ""

    def scopes_of(self, rec: dict) -> set:
        try:
            arr = json.loads(rec.get("scopes") or "[]")
            return set(arr) if isinstance(arr, list) else set()
        except (ValueError, TypeError):
            return set()


# ── 模块级单例（Handler 设置）─────────────────────────────────────
STORE = ApiKeyStore()


# ── CLI：单机模式（auth off）引导 API Key ──────────────────────────
# 默认库路径与运行中的服务一致（app/_data/irhunter.db）。
# create：生成 irh_<32hex>，只存 sha256，明文只打印一次（KEY_ONCE）。
# list  ：列 id/label/role/created_at/revoked_at（不打印 key/哈希）。
# revoke：吊销。
if __name__ == "__main__":
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="IR-Hunter API Key CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create", help="创建 key（明文只打印一次）")
    c.add_argument("--label", required=True)
    c.add_argument("--role", default="viewer",
                   choices=list(VALID_ROLES))
    c.add_argument("--db", default=None)
    l = sub.add_parser("list", help="列出 keys（不含 key/哈希）")
    l.add_argument("--db", default=None)
    r = sub.add_parser("revoke", help="吊销 key")
    r.add_argument("--id", type=int, required=True)
    r.add_argument("--db", default=None)
    a = ap.parse_args()

    store = ApiKeyStore(a.db)
    if a.cmd == "create":
        rec, plain = store.create_key(a.label, a.role, created_by="local")
        print(json.dumps({
            "id": rec.get("id"), "label": rec.get("label"),
            "role": rec.get("role"), "created_at": rec.get("created_at"),
        }, ensure_ascii=False))
        # 明文仅此一次：输出到 stdout（调用方自行保管；不落库、不落日志）
        print("KEY_ONCE:%s" % plain)
    elif a.cmd == "list":
        rows = store.list_keys()
        # 只暴露可读字段，绝不回 key_hash
        out = [{"id": x.get("id"), "label": x.get("label"),
                "role": x.get("role"), "created_at": x.get("created_at"),
                "expires_at": x.get("expires_at"),
                "revoked_at": x.get("revoked_at"),
                "last_used_at": x.get("last_used_at"),
                "created_by": x.get("created_by")} for x in rows]
        print(json.dumps(out, ensure_ascii=False, indent=1))
    else:
        ok = store.revoke_key(a.id)
        print(json.dumps({"id": a.id, "revoked": ok}, ensure_ascii=False))
        sys.exit(0 if ok else 1)
    store.close()
