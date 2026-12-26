# -*- coding: utf-8 -*-
"""alert_store.py — SOAR 告警接入（入站）去重与归属存储。

设计文档 docs/09 §2/§4：告警用唯一键 (source, alert_id) 幂等去重，
绝不重复建案；同时记录投递者（key label）以便 ingest 角色只读自己投的案件。

纯标准库、零第三方。**独立库** IR_HUNTER_ALERT_DB（默认与主库同目录的
alerts.db），与 task_store / api_keys 的 IR_HUNTER_DB 物理分离（v1.5 解耦），
表 alerts(dedupe_key PK, case_id, source, alert_id, created_at, ingested_by)。

本模块只负责「去重登记 + 归属查询」，案件的目录留证（inbound/<alert_id>.json、
alert.json）由 ir_ui.py 负责——那是文件系统纪律，不进数据库。
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import urllib.request

from db_migrate import apply_migrations


def _utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


DEFAULT_DB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "_data", "irhunter.db")


def default_alert_db(main_db: str | None = None) -> str:
    """告警域数据库路径：优先 IR_HUNTER_ALERT_DB，否则与主库同目录的 alerts.db。

    解耦（v1.5）：告警表增长快、保留期短，与案件/任务/密钥库分开文件后，
    可独立备份、独立清理、独立换库，也不会因为 alerts 膨胀把主库撑大。
    """
    return (os.environ.get("IR_HUNTER_ALERT_DB")
            or os.path.join(os.path.dirname(main_db or os.environ.get("IR_HUNTER_DB") or DEFAULT_DB),
                            "alerts.db"))

# schema 迁移（db_migrate）：v1 = 当前建表 SQL 全量快照（IF NOT EXISTS，对已有库幂等）。
# 历史库缺 ingested_by 列的补丁在 _init_schema 用 PRAGMA table_info 条件执行。
ALERTS_MIGRATIONS = [
    (1, """CREATE TABLE IF NOT EXISTS alerts (
        dedupe_key TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        source TEXT NOT NULL,
        alert_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        ingested_by TEXT
    )"""),
    # v2：事件化聚合——asset/rule 指纹 + 归并指向（NULL=主案件）
    (2, """ALTER TABLE alerts ADD COLUMN asset_fp TEXT;
        ALTER TABLE alerts ADD COLUMN rule_fp TEXT;
        ALTER TABLE alerts ADD COLUMN merged_into TEXT;"""),
    # v3（阶段 3，2026-12-12）：SOAR 回写 outbox。状态变化先入队再异步投递，
    # 保证「不丢事件」——SOAR 回调不通不影响平台内流转。
    (3, """CREATE TABLE IF NOT EXISTS alert_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL,
        dedupe_key TEXT NOT NULL,
        event TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )"""),
    # v4（v1.5 切片 2-A）：告警处置状态 pending/merged/ignored/promoted。
    # 旧库由 _init_schema 的 PRAGMA 兜底补列。
    (4, "ALTER TABLE alerts ADD COLUMN status TEXT;"),
    # v5（v1.5 切片 2-B-1）：误报抑制表。命中抑制的告警照常入库但不建案。
    (5, """CREATE TABLE IF NOT EXISTS alert_suppression (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scope TEXT NOT NULL,
        alert_id TEXT,
        asset_fp TEXT,
        rule_fp TEXT,
        until TEXT,
        reason TEXT,
        created_by TEXT,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_supp_lookup
        ON alert_suppression (scope, asset_fp, rule_fp, alert_id);"""),
]


# ── SOAR 回写投递配置（环境变量，不落库/不进日志/不写文件）──
SOAR_CALLBACK_URL_ENV = "SOAR_CALLBACK_URL"
SOAR_HMAC_SECRET_ENV = "SOAR_HMAC_SECRET"

# 退避序列（秒）：1m/5m/30m/2h/12h；之后 cap 上限 24h
SOAR_BACKOFF = (60, 300, 1800, 7200, 43200)
SOAR_BACKOFF_MAX = 86400          # 24h 上限
SOAR_SIGNATURE_HDR = "X-IRH-Signature"
SOAR_TIMESTAMP_HDR = "X-IRH-Timestamp"
SOAR_MAX_ATTEMPTS = 10            # 超过后仍重试但间隔封顶 24h（不设死信，留事件不丢）


def _env(key: str) -> str:
    return (os.environ.get(key) or "").strip()


def soar_callback_url() -> str:
    return _env(SOAR_CALLBACK_URL_ENV)


def soar_hmac_secret() -> str:
    return _env(SOAR_HMAC_SECRET_ENV)


def soar_configured() -> bool:
    """回调地址 + 密钥都已配置才真正投递；否则只入队不投递。"""
    return bool(soar_callback_url() and soar_hmac_secret())


class AlertStore:
    """告警去重表：幂等登记 (source, alert_id) → 案件，记录投递者。"""

    def __init__(self, db_path: str | None = None):
        # 告警域独立库：不再跟主库共用 irhunter.db（见 default_alert_db 注释）
        self.db_path = db_path or default_alert_db()
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def _init_schema(self) -> None:
        # ★ 迁移先于建表：失败即抛 RuntimeError（事务已回滚），拒绝带半升级的库启动。
        apply_migrations(self._conn, "alerts", ALERTS_MIGRATIONS)
        with self._lock, self._conn:
            # 迁移：旧库补 ingested_by 列（表已存在但无此列时；sqlite 无 ADD COLUMN IF NOT EXISTS）
            cols = {r[1] for r in self._conn.execute(
                "PRAGMA table_info(alerts)").fetchall()}
            if "ingested_by" not in cols:
                self._conn.execute(
                    "ALTER TABLE alerts ADD COLUMN ingested_by TEXT")
            # v2 兜底：迁移已加列时这里跳过（PRAGMA 已读到），旧库缺失则补
            if "asset_fp" not in cols:
                self._conn.execute(
                    "ALTER TABLE alerts ADD COLUMN asset_fp TEXT")
            if "rule_fp" not in cols:
                self._conn.execute(
                    "ALTER TABLE alerts ADD COLUMN rule_fp TEXT")
            if "merged_into" not in cols:
                self._conn.execute(
                    "ALTER TABLE alerts ADD COLUMN merged_into TEXT")
            # v4 兜底：处置状态列（迁移已加则跳过）
            if "status" not in cols:
                self._conn.execute(
                    "ALTER TABLE alerts ADD COLUMN status TEXT")

    def dedupe_key(self, source: str, alert_id: str) -> str:
        """唯一键：<source>:<alert_id>。"""
        return "%s:%s" % (source, alert_id)

    def find(self, source: str, alert_id: str) -> dict | None:
        """按 (source, alert_id) 查已登记记录；未登记返回 None。"""
        dk = self.dedupe_key(source, alert_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE dedupe_key=?", (dk,)).fetchone()
        return dict(row) if row else None

    def claim(self, source: str, alert_id: str, case_id: str,
              ingested_by: str, asset_fp: str = "", rule_fp: str = "",
              merged_into: str | None = None) -> tuple[bool, dict]:
        """幂等登记。返回 (is_new, record)。

        is_new=True 表示本次是新登记（应建案）；False 表示重复投递，
        返回已有记录（含已有 case_id），绝不重复建案。
        """
        dk = self.dedupe_key(source, alert_id)
        now = _utcnow()
        with self._lock, self._conn:
            # 先查：已存在则直接返回已有记录
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE dedupe_key=?", (dk,)).fetchone()
            if row:
                return False, dict(row)
            # 不存在则插入（并发安全：PRIMARY KEY 冲突时回退读已有）
            try:
                self._conn.execute(
                    "INSERT INTO alerts (dedupe_key, case_id, source, alert_id,"
                    " created_at, ingested_by, asset_fp, rule_fp, merged_into)"
                    " VALUES (?,?,?,?,?,?,?,?,?)",
                    (dk, case_id, source, alert_id, now, ingested_by,
                     (asset_fp or None), (rule_fp or None), merged_into))
            except sqlite3.IntegrityError:
                row = self._conn.execute(
                    "SELECT * FROM alerts WHERE dedupe_key=?", (dk,)).fetchone()
                if row:
                    return False, dict(row)
                raise
        return True, {"dedupe_key": dk, "case_id": case_id, "source": source,
                       "alert_id": alert_id, "created_at": now,
                       "ingested_by": ingested_by,
                       "asset_fp": (asset_fp or None),
                       "rule_fp": (rule_fp or None),
                       "merged_into": merged_into}

    def find_merge_target(self, asset_fp: str, rule_fp: str,
                          window_hours: int = 90 * 24) -> dict | None:
        """找同 asset + 同 rule 的主案件（merged_into IS NULL），取最近一条。

        归并规则（v1.5 切片 3）：**不再按固定 24h 窗口**——同一持续性告警每跨过
        24h 就新开案件是无用功；是否继续归并由调用方按「主案件是否已结案」
        与「严重度是否升格」判定。这里的 window_hours 只是防陈旧数据全表扫的
        宽上限（默认 90 天），不是业务窗口。
        asset_fp / rule_fp 任一为空时永不命中（无指纹不做归并，避免误合）。
        """
        if not asset_fp or not rule_fp:
            return None
        cutoff = (datetime.datetime.now(datetime.timezone.utc)
                  - datetime.timedelta(hours=window_hours)
                  ).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE asset_fp=? AND rule_fp=?"
                " AND merged_into IS NULL AND created_at >= ?"
                " ORDER BY created_at DESC LIMIT 1",
                (asset_fp, rule_fp, cutoff)).fetchone()
        return dict(row) if row else None

    def list_alerts(self, status=None, source=None, limit: int = 20,
                    offset: int = 0) -> tuple[list[dict], int]:
        """告警列表（分页）。返回 (rows, total)。

        状态取值 pending/merged/ignored/promoted（v4 起有 status 列）：
          - status 列有值就用它（人工处置后写入）
          - 无值回退推导：merged_into 非空 = merged，否则 pending
        status 传 None/'all' 表示不过滤。
        """
        eff = ("COALESCE(NULLIF(status, ''), CASE WHEN merged_into IS NOT NULL"
               " THEN 'merged' ELSE 'pending' END)")
        where, args = [], []
        if status and status != "all":
            where.append(eff + " = ?")
            args.append(status)
        if source:
            where.append("source = ?")
            args.append(source)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            total = int(self._conn.execute(
                "SELECT COUNT(*) FROM alerts" + w, args).fetchone()[0])
            rows = self._conn.execute(
                "SELECT * FROM alerts" + w +
                " ORDER BY created_at DESC LIMIT ? OFFSET ?",
                list(args) + [int(limit), int(offset)]).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            st = (d.get("status") or "").strip()
            if not st:
                st = "merged" if d.get("merged_into") else "pending"
            d["status"] = st
            out.append(d)
        return out, total

    def find_by_alert_id(self, alert_id: str) -> dict | None:
        """按 alert_id 反查告警（「看原文」用；同名取最新）。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE alert_id=?"
                " ORDER BY created_at DESC LIMIT 1", (alert_id,)).fetchone()
        return dict(row) if row else None

    def set_status(self, alert_id: str, status: str) -> int:
        """按 alert_id 更新状态（同 alert_id 多 source 时全改）。返回影响行数。"""
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE alerts SET status=? WHERE alert_id=?",
                (status, alert_id))
        return int(cur.rowcount or 0)

    # ── 切片 2-B-1：误报抑制（命中则照常入库、不建案）──────────────
    def add_suppression(self, scope, asset_fp="", rule_fp="", alert_id="",
                        until=None, reason="", created_by="") -> int:
        """新增一条抑制规则，返回新 id。scope ∈ alert/asset_rule/rule。"""
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO alert_suppression"
                "(scope, alert_id, asset_fp, rule_fp, until, reason,"
                " created_by, created_at) VALUES(?,?,?,?,?,?,?,?)",
                (scope, alert_id or None, asset_fp or None, rule_fp or None,
                 until, reason, created_by, _utcnow()))
        return int(cur.lastrowid or 0)

    def is_suppressed(self, asset_fp="", rule_fp="", alert_id="") -> dict | None:
        """命中返回该抑制规则（dict），未命中 None。until 过期视为未命中。

        匹配语义：alert 比 alert_id；asset_rule 比 asset_fp+rule_fp；rule 只比 rule_fp。
        """
        now = _utcnow()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alert_suppression"
                " WHERE (until IS NULL OR until > ?)"
                " AND ((scope='alert' AND alert_id=?)"
                "   OR (scope='asset_rule' AND asset_fp=? AND rule_fp=?)"
                "   OR (scope='rule' AND rule_fp=?))"
                " ORDER BY id DESC LIMIT 1",
                (now, alert_id or None, asset_fp or None,
                 rule_fp or None, rule_fp or None)).fetchone()
        return dict(row) if row else None

    def list_suppressions(self, limit: int = 100) -> list[dict]:
        """列出现有抑制规则（最新在前）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alert_suppression ORDER BY id DESC LIMIT ?",
                (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    def delete_suppression(self, sid: int) -> int:
        """删除一条抑制规则，返回影响行数。"""
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM alert_suppression WHERE id=?", (int(sid),))
        return int(cur.rowcount or 0)

    def sources(self) -> list[str]:
        """已出现过的告警来源（去重，供前端筛选下拉）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT source FROM alerts ORDER BY source").fetchall()
        return [r[0] for r in rows if r[0]]

    def case_owned_by(self, case_id: str, key_label: str) -> bool:
        """该案件是否由 key_label 投递（ingest 读自己投的案件用）。"""
        if not key_label:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM alerts WHERE case_id=? AND ingested_by=?",
                (case_id, key_label)).fetchone()
        return row is not None

    def ingested_case_ids(self, key_label: str) -> set[str]:
        """该 key_label 投递产生的全部 case_id。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT case_id FROM alerts WHERE ingested_by=?",
                (key_label,)).fetchall()
        return {r["case_id"] for r in rows}

    def source_of(self, case_id: str) -> str:
        """案件来源（alert.json 无记录或异常时回退空串）。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT source FROM alerts WHERE case_id=? LIMIT 1",
                (case_id,)).fetchone()
        return row["source"] if row else ""

    def alert_info(self, case_id: str) -> dict | None:
        """案件对应的告警元信息（source/alert_id/dedupe_key）；非 SOAR 来源返回 None。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT source, alert_id, dedupe_key FROM alerts WHERE case_id=?"
                " ORDER BY created_at ASC LIMIT 1", (case_id,)).fetchone()
        return dict(row) if row else None

    # ── 阶段 3：SOAR 回写 outbox（docs/14 §5）──────────────────────────
    def is_soar_case(self, case_id: str) -> bool:
        """该案件是否由告警接入产生（alerts 表有记录）。非 SOAR 来源不回写。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM alerts WHERE case_id=? LIMIT 1", (case_id,)).fetchone()
        return row is not None

    def enqueue_outbox(self, case_id: str, event: str, payload: dict,
                       dedupe_key: str | None = None) -> int | None:
        """案件状态变化入队回写事件。返回 outbox id；重复（同 case+event+dedupe）返回 None。

        只对 SOAR 来源案件生效（非告警接入的案件不产生回写）。
        幂等：同一 (case_id, event, dedupe_key) 不重复入队（接收方按 event_id 去重）。
        未配置回调地址/密钥时仍照常入队（配置好后再投递，不丢事件）。
        """
        if not self.is_soar_case(case_id):
            return None
        if dedupe_key is None:
            dedupe_key = event
        now = _utcnow()
        payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT 1 FROM alert_outbox WHERE case_id=? AND event=? AND dedupe_key=?",
                (case_id, event, dedupe_key)).fetchone()
            if row:
                return None
            cur = self._conn.execute(
                "INSERT INTO alert_outbox (case_id, dedupe_key, event, payload_json,"
                " attempts, next_attempt_at, status, created_at, updated_at)"
                " VALUES (?,?,?,?,0,?,?,?,?)",
                (case_id, dedupe_key, event, payload_json,
                 time.time(), "pending", now, now))
            return int(cur.lastrowid)

    def claim_outbox_batch(self, limit: int = 10) -> list[dict]:
        """取下一批待投递事件（status IN pending/failed 且 next_attempt_at<=now）。"""
        now = time.time()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alert_outbox WHERE status IN ('pending','failed')"
                " AND next_attempt_at<=? ORDER BY next_attempt_at ASC LIMIT ?",
                (now, limit)).fetchall()
        return [dict(r) for r in rows]

    def mark_outbox_sent(self, outbox_id: int) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE alert_outbox SET status='sent', last_error=NULL,"
                " updated_at=? WHERE id=?",
                (_utcnow(), outbox_id))

    def mark_outbox_failed(self, outbox_id: int, error: str) -> None:
        """投递失败：attempts+1，按退避序列推进 next_attempt_at（cap 24h）。"""
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT attempts FROM alert_outbox WHERE id=?", (outbox_id,)).fetchone()
            attempts = (row[0] if row else 0) + 1
            if attempts - 1 < len(SOAR_BACKOFF):
                wait = SOAR_BACKOFF[attempts - 1]
            else:
                wait = SOAR_BACKOFF_MAX
            self._conn.execute(
                "UPDATE alert_outbox SET attempts=?, status='failed',"
                " next_attempt_at=?, last_error=?, updated_at=? WHERE id=?",
                (attempts, time.time() + wait, error[:500], _utcnow(), outbox_id))

    def outbox_pending_count(self) -> int:
        """未投递成功的事件数（pending + failed）。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM alert_outbox WHERE status IN ('pending','failed')"
            ).fetchone()
        return int(row[0] or 0)

    def sign(self, timestamp: str, body: bytes) -> str:
        """构造 X-IRH-Signature：sha256=hmac_sha256(secret, timestamp + "." + body)。"""
        secret = soar_hmac_secret()
        msg = (timestamp + "." + body.decode("utf-8")).encode("utf-8")
        return "sha256=" + hmac.new(secret.encode("utf-8"), msg,
                                    hashlib.sha256).hexdigest()

    def deliver_one(self, row: dict) -> tuple[bool, str]:
        """投递单条 outbox 事件（同步，供 worker 与测试用）。返回 (ok, 错误)。

        成功：HTTP 2xx → mark_outbox_sent；否则 → mark_outbox_failed。
        """
        url = soar_callback_url()
        secret = soar_hmac_secret()
        if not (url and secret):
            return False, "SOAR 回调未配置（SOAR_CALLBACK_URL/SOAR_HMAC_SECRET）"
        payload = row["payload_json"]
        # 接收端靠 body 里的 event 区分事件类型、靠 event_id 做幂等去重，
        # 故发送前把二者注入 body（签名随之基于最终 body 计算）。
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
        sig = self.sign(timestamp, body)
        req = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json",
                     SOAR_TIMESTAMP_HDR: timestamp,
                     SOAR_SIGNATURE_HDR: sig})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                code = resp.status
                if not (200 <= code < 300):
                    self.mark_outbox_failed(row["id"], "HTTP %d" % code)
                    return False, "HTTP %d" % code
            self.mark_outbox_sent(row["id"])
            return True, ""
        except Exception as e:                              # noqa: BLE001
            self.mark_outbox_failed(row["id"], str(e))
            return False, str(e)

    def deliver_once(self, limit: int = 10) -> dict:
        """投递一批待发事件（worker 每轮调用；测试可同步调用）。"""
        rows = self.claim_outbox_batch(limit)
        sent = failed = skipped = 0
        for row in rows:
            ok, err = self.deliver_one(row)
            if ok:
                sent += 1
            else:
                if "未配置" in err:
                    skipped += 1
                else:
                    failed += 1
        return {"claimed": len(rows), "sent": sent, "failed": failed,
                "skipped": skipped}

    def start_delivery_worker(self, stop_flag: dict | None = None,
                              interval: float = 5.0) -> threading.Thread:
        """启动后台投递线程（daemon）。未配置回调时每轮立即返回，不空转报错。"""
        if stop_flag is None:
            stop_flag = {"flag": False}

        def _loop():
            while not stop_flag.get("flag", False):
                try:
                    self.deliver_once(10)
                except Exception:                           # noqa: BLE001
                    pass
                waited = 0.0
                while waited < interval and not stop_flag.get("flag", False):
                    time.sleep(0.2)
                    waited += 0.2

        t = threading.Thread(target=_loop, name="soar-outbox-delivery",
                             daemon=True)
        t.start()
        return t

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass


def _make_store():
    """按 IR_HUNTER_ALERT_DB 选择实现。

    - ``postgresql://user:pw@host:port/db`` → PgAlertStore（告警域上 PG，方案 1）
    - 其它（文件路径/未设置）→ 当前 SQLite AlertStore

    PG 初始化失败时降级 SQLite 并打印一行警告——宁可告警落盘慢，也不要让
    告警接入整体不可用（现场排障时这行日志就是线索）。
    """
    dsn = (os.environ.get("IR_HUNTER_ALERT_DB") or "").strip()
    if dsn.startswith(("postgresql://", "postgres://")):
        try:
            from alert_store_pg import PgAlertStore
            st = PgAlertStore(dsn)
            # 脱敏：只打印 host/db，绝不打印口令
            tail = dsn.split("@")[-1] if "@" in dsn else dsn
            print("告警域存储：PostgreSQL（%s）" % tail)
            return st
        except Exception as e:                          # noqa: BLE001
            print("告警域存储：PostgreSQL 初始化失败（%s: %s），降级 SQLite"
                  % (type(e).__name__, e))
            # 降级时 DSN 不是文件路径，必须临时摘掉，否则 SQLite 会把它当路径
            _dsn = os.environ.pop("IR_HUNTER_ALERT_DB", None)
            try:
                st = AlertStore()
            finally:
                if _dsn is not None:
                    os.environ["IR_HUNTER_ALERT_DB"] = _dsn
            print("告警域存储：SQLite（%s）" % st.db_path)
            return st
    st = AlertStore()
    print("告警域存储：SQLite（%s）" % st.db_path)
    return st


# ── 模块级单例（Handler 设置；测试隔离用 IR_HUNTER_DB / IR_HUNTER_ALERT_DB 覆盖）──
STORE = _make_store()


def selftest():
    """自证：outbox 入队/幂等/取件/退避/签名/未配置不投递。"""
    import tempfile
    out = []
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "t.db")
        s = AlertStore(db)
        s._conn.execute(
            "INSERT INTO alerts (dedupe_key, case_id, source, alert_id,"
            " created_at, ingested_by) VALUES (?,?,?,?,?,?)",
            ("s:a1", "case-alert-s-a1", "s", "a1", _utcnow(), "ingest"))
        s._conn.commit()

        # 1) 非 SOAR 来源不入队
        assert s.enqueue_outbox("case-manual-1", "state.changed", {}) is None
        out.append("非SOAR不入队: ok")

        # 2) 入队 + 幂等
        oid = s.enqueue_outbox("case-alert-s-a1", "case.created",
                               {"state": "草稿"})
        assert oid is not None
        dup = s.enqueue_outbox("case-alert-s-a1", "case.created",
                               {"state": "草稿"})
        assert dup is None, "同事件重复入队应被幂等拒绝"
        out.append("入队幂等: id=%s dup=%s" % (oid, dup))

        # 3) 取件（未配置回调 → 保留）
        assert s.outbox_pending_count() == 1
        r = s.deliver_once(10)
        assert r["claimed"] == 1 and r["skipped"] == 1, r
        assert s.outbox_pending_count() == 1, "未配置回调必须保留事件"
        out.append("未配置保留: %s" % r)

        # 4) 签名格式
        body = '{"state":"草稿"}'.encode("utf-8")
        sig = s.sign("1700000000", body)
        assert sig.startswith("sha256=") and len(sig) == 7 + 64, sig
        out.append("签名格式: %s..." % sig[:20])

        # 5) 退避推进（配假回调，故意失败）
        os.environ["SOAR_CALLBACK_URL"] = "http://127.0.0.1:1/none"
        os.environ["SOAR_HMAC_SECRET"] = "testsecret"
        try:
            s._conn.execute("UPDATE alert_outbox SET next_attempt_at=0 WHERE id=?",
                            (oid,))
            s._conn.commit()
            s.deliver_once(10)
            row = s._conn.execute(
                "SELECT * FROM alert_outbox WHERE id=?", (oid,)).fetchone()
            d = dict(row)
            assert d["attempts"] >= 1, d
            assert d["next_attempt_at"] > time.time(), "退避应推进到未来"
            assert d["status"] == "failed", d
            out.append("退避: attempts=%s next_after=%.0fs status=%s" %
                       (d["attempts"], d["next_attempt_at"] - time.time(), d["status"]))
        finally:
            os.environ.pop("SOAR_CALLBACK_URL", None)
            os.environ.pop("SOAR_HMAC_SECRET", None)

        s.close()
    return out


if __name__ == "__main__":
    for line in selftest():
        print(line)
    print("alert_store selftest: PASS")
