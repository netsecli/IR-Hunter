# -*- coding: utf-8 -*-
"""alert_store_pg.py — 告警域 PostgreSQL 实现（v1.5 解耦 / 方案 1）。

与 alert_store.AlertStore 保持同一套方法签名，由 alert_store 按
IR_HUNTER_ALERT_DB 是否为 postgresql:// 自动选择实现。

为什么告警域用 PG（2026-12-12 用户拍板）：
  - 告警是高频写入 + 多维查询（时间/资产/规则/状态/严重度），SQLite 库级写锁排队；
  - outbox 出队需要 SKIP LOCKED 语义，SQLite 只能「应用层加锁 + 时间轮询」；
  - 独立容器部署后天然要跨进程，SQLite 文件不适合多写入方。

依赖：psycopg2-binary（仅本模块需要）。它作为组件打进 alert 服务镜像，
用户拿到容器即可启动，不需要联网装东西——不影响「零依赖」的交付口径。

设计：本类不复用 AlertStore 的 SQL（方言不同），但复用它定义的表结构与
业务语义；纯逻辑（dedupe_key / sign / deliver_one）保持同一实现思路。
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import threading
import time
import urllib.request

try:                                     # 允许本地无 psycopg2 时 import 本模块不炸
    import psycopg2
    import psycopg2.extras
except ImportError:                      # pragma: no cover
    psycopg2 = None

from alert_store import (
    SOAR_BACKOFF, SOAR_BACKOFF_MAX, SOAR_SIGNATURE_HDR, SOAR_TIMESTAMP_HDR,
    soar_callback_url, soar_configured, soar_hmac_secret,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    dedupe_key  TEXT PRIMARY KEY,
    case_id     TEXT NOT NULL,
    source      TEXT NOT NULL,
    alert_id    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    ingested_by TEXT,
    asset_fp    TEXT,
    rule_fp     TEXT,
    merged_into TEXT,
    status      TEXT
);
CREATE TABLE IF NOT EXISTS alert_outbox (
    id              BIGSERIAL PRIMARY KEY,
    case_id         TEXT NOT NULL,
    dedupe_key      TEXT NOT NULL,
    event           TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at DOUBLE PRECISION NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    last_error      TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_merge
    ON alerts (asset_fp, rule_fp, merged_into, created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_case ON alerts (case_id);
CREATE INDEX IF NOT EXISTS idx_outbox_due ON alert_outbox (status, next_attempt_at);
CREATE TABLE IF NOT EXISTS alert_suppression (
    id          BIGSERIAL PRIMARY KEY,
    scope       TEXT NOT NULL,
    alert_id    TEXT,
    asset_fp    TEXT,
    rule_fp     TEXT,
    "until"     TEXT,
    reason      TEXT,
    created_by  TEXT,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_supp_lookup
    ON alert_suppression (scope, asset_fp, rule_fp, alert_id);
"""


def _utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def available() -> bool:
    return psycopg2 is not None


class PgAlertStore:
    """PostgreSQL 版告警存储。方法签名与 AlertStore 一致。"""

    backend = "postgresql"

    def __init__(self, dsn: str):
        if psycopg2 is None:
            raise RuntimeError(
                "未安装 psycopg2：告警域切 PostgreSQL 需要 psycopg2-binary"
                "（镜像构建时已打入；本地开发可用 IR_HUNTER_ALERT_DB 指向 sqlite 文件）")
        self.dsn = dsn
        self._lock = threading.RLock()
        self._conn = psycopg2.connect(dsn)
        self._conn.autocommit = False
        self._init_schema()

    # ── 基础设施 ──────────────────────────────────────────────
    def _init_schema(self) -> None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute(SCHEMA)
            # v4 兜底：老库（表已存在）补 status 列；PG 支持 IF NOT EXISTS
            cur.execute("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS status TEXT")
        self._conn.commit()

    def _q(self, sql: str, args=(), one: bool = False):
        with self._lock, self._conn.cursor() as cur:
            cur.execute(sql, args)
            if cur.description is None:
                return None
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description]
        dicts = [dict(zip(cols, r)) for r in rows]
        if one:
            return dicts[0] if dicts else None
        return dicts

    def _x(self, sql: str, args=()) -> int:
        with self._lock:
            with self._conn.cursor() as cur:
                cur.execute(sql, args)
                n = cur.rowcount
            self._conn.commit()
            return n

    # ── 告警去重与归属 ────────────────────────────────────────
    def dedupe_key(self, source: str, alert_id: str) -> str:
        return "%s:%s" % (source, alert_id)

    def find(self, source: str, alert_id: str) -> dict | None:
        return self._q("SELECT * FROM alerts WHERE dedupe_key=%s",
                       (self.dedupe_key(source, alert_id),), one=True)

    def claim(self, source: str, alert_id: str, case_id: str,
              ingested_by: str, asset_fp: str = "", rule_fp: str = "",
              merged_into: str | None = None) -> tuple[bool, dict]:
        dk = self.dedupe_key(source, alert_id)
        now = _utcnow()
        with self._lock:
            with self._conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO alerts (dedupe_key, case_id, source, alert_id,"
                    " created_at, ingested_by, asset_fp, rule_fp, merged_into)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    " ON CONFLICT (dedupe_key) DO NOTHING",
                    (dk, case_id, source, alert_id, now, ingested_by,
                     asset_fp or None, rule_fp or None, merged_into))
                inserted = cur.rowcount == 1
            self._conn.commit()
        if inserted:
            return True, {"dedupe_key": dk, "case_id": case_id, "source": source,
                          "alert_id": alert_id, "created_at": now,
                          "ingested_by": ingested_by,
                          "asset_fp": asset_fp or None,
                          "rule_fp": rule_fp or None,
                          "merged_into": merged_into}
        return False, self.find(source, alert_id) or {}

    def find_merge_target(self, asset_fp: str, rule_fp: str,
                          window_hours: int = 90 * 24) -> dict | None:
        """同 SQLite 版：不再按 24h 归并，window_hours 只是防陈旧的宽上限。"""
        if not asset_fp or not rule_fp:
            return None
        cutoff = (datetime.datetime.now(datetime.timezone.utc)
                  - datetime.timedelta(hours=window_hours)
                  ).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self._q(
            "SELECT * FROM alerts WHERE asset_fp=%s AND rule_fp=%s"
            " AND merged_into IS NULL AND created_at >= %s"
            " ORDER BY created_at DESC LIMIT 1",
            (asset_fp, rule_fp, cutoff), one=True)

    def list_alerts(self, status=None, source=None, limit: int = 20,
                    offset: int = 0) -> tuple[list[dict], int]:
        """告警列表（分页）；语义同 SQLite 版（status 列优先，无值按 merged_into 推导）。"""
        eff = ("COALESCE(NULLIF(status, ''), CASE WHEN merged_into IS NOT NULL"
               " THEN 'merged' ELSE 'pending' END)")
        where, args = [], []
        if status and status != "all":
            where.append(eff + " = %s")
            args.append(status)
        if source:
            where.append("source = %s")
            args.append(source)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        rows = self._q("SELECT * FROM alerts" + w +
                       " ORDER BY created_at DESC LIMIT %s OFFSET %s",
                       list(args) + [int(limit), int(offset)])
        cnt = self._q("SELECT COUNT(*) AS n FROM alerts" + w, args, one=True)
        for d in rows:
            st = (d.get("status") or "").strip()
            if not st:
                st = "merged" if d.get("merged_into") else "pending"
            d["status"] = st
        return rows, int((cnt or {}).get("n") or 0)

    def find_by_alert_id(self, alert_id: str) -> dict | None:
        return self._q("SELECT * FROM alerts WHERE alert_id=%s"
                       " ORDER BY created_at DESC LIMIT 1", (alert_id,), one=True)

    def set_status(self, alert_id: str, status: str) -> int:
        """按 alert_id 更新状态（同 alert_id 多 source 时全改）。返回影响行数。"""
        with self._lock:
            with self._conn.cursor() as cur:
                cur.execute("UPDATE alerts SET status=%s WHERE alert_id=%s",
                            (status, alert_id))
                n = cur.rowcount
            self._conn.commit()
        return int(n or 0)

    # ── 切片 2-B-1：误报抑制 ─────────────────────────────────
    def add_suppression(self, scope, asset_fp="", rule_fp="", alert_id="",
                        until=None, reason="", created_by="") -> int:
        """新增一条抑制规则，返回新 id。scope ∈ alert/asset_rule/rule。"""
        with self._lock:
            with self._conn.cursor() as cur:
                cur.execute(
                    'INSERT INTO alert_suppression'
                    '(scope, alert_id, asset_fp, rule_fp, "until", reason,'
                    ' created_by, created_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)'
                    ' RETURNING id',
                    (scope, alert_id or None, asset_fp or None, rule_fp or None,
                     until, reason, created_by, _utcnow()))
                row = cur.fetchone()
            self._conn.commit()
        return int(row[0]) if row else 0

    def is_suppressed(self, asset_fp="", rule_fp="", alert_id="") -> dict | None:
        """命中返回该抑制规则（dict），未命中 None。until 过期视为未命中。"""
        now = _utcnow()
        return self._q(
            'SELECT * FROM alert_suppression'
            ' WHERE ("until" IS NULL OR "until" > %s)'
            " AND ((scope='alert' AND alert_id=%s)"
            "   OR (scope='asset_rule' AND asset_fp=%s AND rule_fp=%s)"
            "   OR (scope='rule' AND rule_fp=%s))"
            ' ORDER BY id DESC LIMIT 1',
            (now, alert_id or None, asset_fp or None,
             rule_fp or None, rule_fp or None), one=True)

    def list_suppressions(self, limit: int = 100) -> list[dict]:
        """列出现有抑制规则（最新在前）。"""
        return self._q("SELECT * FROM alert_suppression"
                       " ORDER BY id DESC LIMIT %s", (int(limit),))

    def delete_suppression(self, sid: int) -> int:
        """删除一条抑制规则，返回影响行数。"""
        with self._lock:
            with self._conn.cursor() as cur:
                cur.execute("DELETE FROM alert_suppression WHERE id=%s", (int(sid),))
                n = cur.rowcount
            self._conn.commit()
        return int(n or 0)

    def sources(self) -> list[str]:
        rows = self._q("SELECT DISTINCT source FROM alerts ORDER BY source")
        return [r["source"] for r in rows if r.get("source")]

    def case_owned_by(self, case_id: str, key_label: str) -> bool:
        if not key_label:
            return False
        return self._q(
            "SELECT 1 AS hit FROM alerts WHERE case_id=%s AND ingested_by=%s LIMIT 1",
            (case_id, key_label), one=True) is not None

    def ingested_case_ids(self, key_label: str) -> set:
        rows = self._q("SELECT DISTINCT case_id FROM alerts WHERE ingested_by=%s",
                       (key_label,))
        return {r["case_id"] for r in rows}

    def alert_info(self, case_id: str) -> dict | None:
        return self._q(
            "SELECT source, alert_id, dedupe_key FROM alerts WHERE case_id=%s"
            " ORDER BY created_at ASC LIMIT 1", (case_id,), one=True)

    def is_soar_case(self, case_id: str) -> bool:
        return self._q("SELECT 1 AS hit FROM alerts WHERE case_id=%s LIMIT 1",
                       (case_id,), one=True) is not None

    # ── outbox ───────────────────────────────────────────────
    def enqueue_outbox(self, case_id: str, event: str, payload: dict,
                       dedupe_key: str | None = None) -> int | None:
        if not self.is_soar_case(case_id):
            return None
        if dedupe_key is None:
            dedupe_key = event
        now = _utcnow()
        payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            with self._conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM alert_outbox WHERE case_id=%s AND event=%s AND dedupe_key=%s",
                    (case_id, event, dedupe_key))
                if cur.fetchone():
                    self._conn.commit()
                    return None
                cur.execute(
                    "INSERT INTO alert_outbox (case_id, dedupe_key, event, payload_json,"
                    " attempts, next_attempt_at, status, created_at, updated_at)"
                    " VALUES (%s,%s,%s,%s,0,%s,'pending',%s,%s) RETURNING id",
                    (case_id, dedupe_key, event, payload_json, time.time(), now, now))
                new_id = cur.fetchone()[0]
            self._conn.commit()
        return int(new_id)

    def claim_outbox_batch(self, limit: int = 10) -> list[dict]:
        """取一批待投事件；用 SKIP LOCKED 避免多 worker 抢同一条。"""
        now = time.time()
        with self._lock:
            with self._conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM alert_outbox WHERE status IN ('pending','failed')"
                    " AND next_attempt_at <= %s ORDER BY next_attempt_at ASC"
                    " LIMIT %s FOR UPDATE SKIP LOCKED", (now, limit))
                cols = [d[0] for d in cur.description]
                rows = [dict(zip(cols, r)) for r in cur.fetchall()]
            self._conn.commit()
        return rows

    def mark_outbox_sent(self, outbox_id: int) -> None:
        self._x("UPDATE alert_outbox SET status='sent', last_error=NULL,"
                " updated_at=%s WHERE id=%s", (_utcnow(), outbox_id))

    def mark_outbox_failed(self, outbox_id: int, error: str) -> None:
        row = self._q("SELECT attempts FROM alert_outbox WHERE id=%s", (outbox_id,), one=True)
        attempts = (row["attempts"] if row else 0) + 1
        wait = SOAR_BACKOFF[attempts - 1] if attempts - 1 < len(SOAR_BACKOFF) else SOAR_BACKOFF_MAX
        self._x("UPDATE alert_outbox SET attempts=%s, status='failed',"
                " next_attempt_at=%s, last_error=%s, updated_at=%s WHERE id=%s",
                (attempts, time.time() + wait, (error or "")[:500], _utcnow(), outbox_id))

    def outbox_pending_count(self) -> int:
        row = self._q("SELECT COUNT(*) AS n FROM alert_outbox"
                      " WHERE status IN ('pending','failed')", one=True)
        return int((row or {}).get("n") or 0)

    # ── 投递（纯逻辑，与 SQLite 版一致）──────────────────────
    def sign(self, timestamp: str, body: bytes) -> str:
        secret = soar_hmac_secret()
        msg = (timestamp + "." + body.decode("utf-8")).encode("utf-8")
        return "sha256=" + hmac.new(secret.encode("utf-8"), msg,
                                    hashlib.sha256).hexdigest()

    def deliver_one(self, row: dict) -> tuple[bool, str]:
        url = soar_callback_url()
        secret = soar_hmac_secret()
        if not (url and secret):
            return False, "SOAR 回调未配置（SOAR_CALLBACK_URL/SOAR_HMAC_SECRET）"
        payload = row["payload_json"]
        try:
            _p = json.loads(payload)
        except (ValueError, TypeError):
            _p = None
        if isinstance(_p, dict):
            _p.setdefault("event", row.get("event"))
            _p["event_id"] = row.get("id")
            payload = json.dumps(_p, ensure_ascii=False, separators=(",", ":"))
        body = payload.encode("utf-8")
        timestamp = str(int(time.time()))
        req = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json",
                     SOAR_TIMESTAMP_HDR: timestamp,
                     SOAR_SIGNATURE_HDR: self.sign(timestamp, body)})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                code = resp.status
                if not (200 <= code < 300):
                    self.mark_outbox_failed(row["id"], "HTTP %d" % code)
                    return False, "HTTP %d" % code
            self.mark_outbox_sent(row["id"])
            return True, ""
        except Exception as e:                          # noqa: BLE001
            self.mark_outbox_failed(row["id"], str(e))
            return False, str(e)

    def deliver_once(self, limit: int = 10) -> dict:
        rows = self.claim_outbox_batch(limit)
        sent = failed = skipped = 0
        for row in rows:
            ok, err = self.deliver_one(row)
            if ok:
                sent += 1
            elif "未配置" in err:
                skipped += 1
            else:
                failed += 1
        return {"claimed": len(rows), "sent": sent, "failed": failed, "skipped": skipped}

    def start_delivery_worker(self, stop_flag: dict | None = None,
                              interval: float = 5.0) -> threading.Thread:
        if stop_flag is None:
            stop_flag = {"flag": False}

        def _loop():
            while not stop_flag.get("flag", False):
                try:
                    self.deliver_once(10)
                except Exception:                       # noqa: BLE001
                    pass
                waited = 0.0
                while waited < interval and not stop_flag.get("flag", False):
                    time.sleep(0.2)
                    waited += 0.2

        t = threading.Thread(target=_loop, name="soar-outbox-delivery-pg", daemon=True)
        t.start()
        return t

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:                                # noqa: BLE001
            pass
