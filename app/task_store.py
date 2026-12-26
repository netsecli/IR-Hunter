#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
task_store.py — 任务/待办持久化后端（sqlite3，纯标准库）
=========================================================
用户明确要求「提供数据库」。用 Python 标准库 sqlite3 落地任务持久化，
零第三方依赖、断网可用，与现有 cases 目录 JSON 存储解耦。

表 tasks：
  id INTEGER PK AUTOINCREMENT
  case_id  TEXT          -- 关联案件 id（可空）
  title    TEXT          -- 任务标题（≤200）
  assignee TEXT          -- 负责人（可空）
  status   TEXT DEFAULT 'pending'  -- pending/doing/done
  due      TEXT          -- 截止日期（可空，ISO）
  created_by TEXT        -- 创建者（auth off 用 'local'）
  created_at TEXT        -- 创建时间（ISO UTC）
  updated_at TEXT        -- 更新时间（ISO UTC）
索引：case_id、assignee、status。

接口（ir_ui.py 接入）：
  GET    /api/tasks?assignee=&status=&case_id=   → 列表（created_at desc）
  POST   /api/tasks   {title, case_id?, assignee?, due?}  → 新建
  PATCH  /api/tasks/<id>  {title/assignee/status/due...}  → 更新（创建者或 admin）
  DELETE /api/tasks/<id>  → 删除（创建者或 admin）
  GET    /api/tasks/summary  → {pending, doing, done}

安全：SQL 全参数化（防注入）；title ≤200；status 白名单 pending/doing/done。
"""
import os
import sqlite3
import threading
import datetime

from db_migrate import apply_migrations

DEFAULT_DB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "_data", "irhunter.db")

# schema 迁移（db_migrate）：v1 = 当前建表 + 索引全量快照（executescript 支持多语句）。
# 全部 IF NOT EXISTS，对已有库幂等、不丢数据。
TASKS_MIGRATIONS = [
    (1, """CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT,
        title TEXT NOT NULL,
        assignee TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        due TEXT,
        created_by TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_tasks_case ON tasks(case_id);
    CREATE INDEX IF NOT EXISTS idx_tasks_assignee ON tasks(assignee);
    CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status)"""),
]

VALID_STATUS = ("pending", "doing", "done")
MAX_TITLE = 200

# 允许 PATCH 更新的字段白名单
PATCH_FIELDS = ("title", "assignee", "status", "due", "case_id")


def _utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class TaskStore:
    """任务存储：单文件 sqlite3，线程安全（RLock + check_same_thread=False）。"""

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
        # ★ 迁移统一建表+建索引（含 IF NOT EXISTS 幂等）；失败即抛，拒绝带半升级库启动。
        apply_migrations(self._conn, "tasks", TASKS_MIGRATIONS)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ── 查询 ──
    def list_tasks(self, assignee: str | None = None,
                   status: str | None = None,
                   case_id: str | None = None) -> list[dict]:
        sql = "SELECT * FROM tasks WHERE 1=1"
        args: list = []
        if assignee:
            sql += " AND assignee=?"
            args.append(assignee)
        if status:
            sql += " AND status=?"
            args.append(status)
        if case_id:
            sql += " AND case_id=?"
            args.append(case_id)
        sql += " ORDER BY created_at DESC, id DESC"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    def get_task(self, task_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        return dict(row) if row else None

    def create_task(self, title: str, case_id: str | None = None,
                    assignee: str | None = None, due: str | None = None,
                    created_by: str = "local") -> dict:
        now = _utcnow()
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO tasks (case_id, title, assignee, status, due, "
                "created_by, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (case_id or None, title, assignee or None, "pending",
                 due or None, created_by, now, now))
            task_id = cur.lastrowid
        return self.get_task(task_id)

    def update_task(self, task_id: int, fields: dict) -> dict | None:
        """更新指定字段。fields 只取白名单。返回更新后的任务或 None（不存在）。"""
        if not self.get_task(task_id):
            return None
        allowed = {k: v for k, v in fields.items() if k in PATCH_FIELDS}
        if not allowed:
            return self.get_task(task_id)
        now = _utcnow()
        sets = ", ".join("%s=?" % k for k in allowed)
        args = list(allowed.values()) + [now, task_id]
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE tasks SET %s, updated_at=? WHERE id=?" % sets, args)
        return self.get_task(task_id)

    def delete_task(self, task_id: int) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM tasks WHERE id=?", (task_id,))
        return cur.rowcount > 0

    def summary(self) -> dict:
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, COUNT(*) AS n FROM tasks GROUP BY status").fetchall()
        out = {"pending": 0, "doing": 0, "done": 0}
        for r in rows:
            if r["status"] in out:
                out[r["status"]] = r["n"]
        return out


# ── 模块级单例（Handler 设置）─────────────────────────────────────
# 测试隔离：IR_HUNTER_DB 可覆盖（测试用独立库）。
STORE = TaskStore()


def validate_status(status: str) -> bool:
    return status in VALID_STATUS


def validate_title(title: str) -> tuple[bool, str]:
    if not title or not title.strip():
        return False, "标题不能为空"
    if len(title.strip()) > MAX_TITLE:
        return False, "标题过长（≤%d）" % MAX_TITLE
    return True, ""
