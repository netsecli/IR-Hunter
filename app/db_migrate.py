"""db_migrate —— 统一 sqlite schema 迁移机制（v1.4.0 能力 A1/C2）

背景（2026-12-11 实测）：api_keys.py / task_store.py / alert_store.py 三处各连同一个
IR_HUNTER_DB，但都只用 `CREATE TABLE IF NOT EXISTS`，没有版本号与迁移机制。一旦表结构
变更，老用户的库不会被升级，只能手工删库——这是 IRIS（有 upgrades/ + alembic）明显强于
我们的地方，本次补齐。

设计约束（与产品定位一致）：
- 纯标准库 sqlite3，无第三方依赖；
- 用 `PRAGMA user_version` 存版本号（sqlite 自带，零额外表）；
- 迁移按 version 升序执行，每个迁移在事务内执行，失败即回滚并抛异常（拒绝带着半升级的库启动）；
- 幂等：重复调用不会重复执行已应用的迁移；
- 不假设表已存在；迁移脚本自己写 CREATE/ALTER。

用法：
    from db_migrate import apply_migrations
    apply_migrations(conn, "api_keys", API_KEYS_MIGRATIONS)

迁移脚本写成 MIGRATIONS = [(1, "CREATE TABLE ..."), (2, "ALTER TABLE ...")]
"""

import datetime
import sqlite3


def _ensure_registry(conn):
    """迁移登记表：按 (module, version) 记录，**不是**库级 PRAGMA user_version。

    ★ 为什么不用 PRAGMA user_version（2026-12-12 实测缺陷）：
      api_keys / task_store / alert_store 三处共用同一个 _data/irhunter.db，
      而 user_version 是**整库一个值**。第一个模块把版本推到 1 后，后两个模块
      读到 1>=1 直接跳过迁移 —— tasks / alerts 表根本没被创建，而且**静默无报错**
      （比报错更危险）。改用 (module, version) 登记表后，各模块版本彼此独立。
    """
    conn.execute("""CREATE TABLE IF NOT EXISTS schema_migrations (
        module TEXT NOT NULL,
        version INTEGER NOT NULL,
        applied_at TEXT NOT NULL,
        PRIMARY KEY (module, version)
    )""")


def _current_version(conn, name):
    """该模块已应用的最高版本（无记录 → 0）。"""
    _ensure_registry(conn)
    row = conn.execute(
        "SELECT MAX(version) FROM schema_migrations WHERE module=?",
        (name,)).fetchone()
    return int(row[0] or 0)


def apply_migrations(conn, name, migrations):
    """把 migrations 里 version 大于当前版本的脚本按序执行（按 name 独立计版本）。

    返回 dict：{name, before, after, applied:[versions], skipped:[versions]}
    失败时抛 RuntimeError（事务已回滚，登记表保持原值）。
    """
    if not migrations:
        raise ValueError("migrations 不能为空")

    seen = set()
    for ver, sql in migrations:
        if not isinstance(ver, int) or ver <= 0:
            raise ValueError("迁移版本号必须是正整数：%r" % (ver,))
        if ver in seen:
            raise ValueError("迁移版本号重复：%d" % ver)
        if not isinstance(sql, str) or not sql.strip():
            raise ValueError("迁移 %d 的 SQL 为空" % ver)
        seen.add(ver)

    ordered = sorted(migrations, key=lambda x: x[0])
    _ensure_registry(conn)
    before = _current_version(conn, name)
    applied, skipped = [], []

    for ver, sql in ordered:
        if ver <= before:
            skipped.append(ver)
            continue
        try:
            conn.execute("BEGIN")
            conn.executescript(sql + ";")
            # 不允许跳号：必须严格 +1，防止漏写迁移导致状态不可推
            if ver != _current_version(conn, name) + 1:
                raise RuntimeError(
                    "迁移版本不连续：期望 %d，实际 %d"
                    % (_current_version(conn, name) + 1, ver))
            conn.execute(
                "INSERT INTO schema_migrations (module, version, applied_at) "
                "VALUES (?,?,?)",
                (name, ver,
                 datetime.datetime.now(datetime.timezone.utc)
                 .strftime("%Y-%m-%dT%H:%M:%SZ")))
            # 同时把库级 user_version 写成「本库已应用的最高版本」，仅供外部观察，
            # 不参与任何判定（判定一律看 schema_migrations）。
            _bump_user_version(conn)
            conn.commit()
            applied.append(ver)
        except Exception as e:
            conn.rollback()
            raise RuntimeError("迁移 %s v%d 失败，已回滚：%s" % (name, ver, e))

    after = _current_version(conn, name)
    return {"name": name, "before": before, "after": after,
            "applied": applied, "skipped": skipped}


def _bump_user_version(conn):
    """把 PRAGMA user_version 更新为登记表中的最高版本（信息性字段，不参与判定）。"""
    try:
        row = conn.execute(
            "SELECT MAX(version) FROM schema_migrations").fetchone()
        v = int(row[0] or 0)
        conn.execute("PRAGMA user_version = %d" % v)
    except Exception:
        pass


def selftest():
    """自证：建库 → 应用两版迁移 → 幂等重放 → 校验表与版本 → 校验失败回滚。

    另覆盖 2026-12-12 修复的真实缺陷：**多模块共用同一个 db 文件时，
    各模块的迁移版本必须彼此独立**（旧版用库级 PRAGMA user_version，
    第二个模块会跳过迁移、表静默不建）。
    """
    out = []
    conn = sqlite3.connect(":memory:")
    migs = [
        (1, "CREATE TABLE k (id INTEGER PRIMARY KEY, label TEXT)"),
        (2, "ALTER TABLE k ADD COLUMN role TEXT DEFAULT 'viewer'"),
    ]
    r1 = apply_migrations(conn, "selftest", migs)
    out.append("首次: before=%d after=%d applied=%s" % (r1["before"], r1["after"], r1["applied"]))
    assert r1["applied"] == [1, 2] and r1["after"] == 2

    r2 = apply_migrations(conn, "selftest", migs)
    out.append("重放: before=%d after=%d applied=%s skipped=%s" %
               (r2["before"], r2["after"], r2["applied"], r2["skipped"]))
    assert r2["applied"] == [] and r2["skipped"] == [1, 2]

    cols = [x[1] for x in conn.execute("PRAGMA table_info(k)").fetchall()]
    out.append("列: %s" % cols)
    assert cols == ["id", "label", "role"]

    # ★ 多模块共库：A、B 两模块各自 v1 都必须真正建表（互不干扰）
    conn_shared = sqlite3.connect(":memory:")
    ra = apply_migrations(conn_shared, "mod_a", [(1, "CREATE TABLE ta (x INTEGER)")])
    rb = apply_migrations(conn_shared, "mod_b", [(1, "CREATE TABLE tb (x INTEGER)")])
    tabs = [r[0] for r in conn_shared.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    out.append("多模块共库: mod_a applied=%s mod_b applied=%s 表=%s" %
               (ra["applied"], rb["applied"], sorted(tabs)))
    assert ra["applied"] == [1] and rb["applied"] == [1], "共用 db 时第二个模块被跳过（缺陷回归）"
    assert "ta" in tabs and "tb" in tabs, "共用 db 时第二个模块的表没建出来"

    # 失败回滚：坏 SQL 必须回滚且版本不前进
    conn2 = sqlite3.connect(":memory:")
    bad = [(1, "CREATE TABLE a (x INTEGER)"), (2, "THIS IS NOT SQL")]
    try:
        apply_migrations(conn2, "bad", bad)
        out.append("失败用例: 未抛异常（BUG）")
        raise AssertionError("坏迁移未抛异常")
    except RuntimeError as e:
        ver = _current_version(conn2, "bad")
        out.append("失败用例: 已回滚，版本=%d，错误=%s" % (ver, str(e)[:60]))
        assert ver == 1, "回滚后版本应为 1，实际 %d" % ver
        tables = [r[0] for r in conn2.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        assert "a" in tables
    return out


if __name__ == "__main__":
    for line in selftest():
        print(line)
    print("db_migrate selftest: PASS")
