#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
enable_team_mode.py — 团队模式（auth on）一键启用
==================================================
用途：把「单机模式（--auth off）」一键切到「团队模式（--auth on）」，并
      自动完成老案件 ACL 迁移，交付操作手册（打印启用方式/初始账号/备份/回滚）。

一条命令完成：
  1. 检查/创建 app/_auth（若已有用户则提示，不覆盖）；
  2. 创建初始管理员（--admin-user + IR_HUNTER_INIT_PASSWORD 环境变量口令，
     或交互输入；口令 ≥8 位，不落日志/不打印）；
  3. 自动执行 ACL 迁移（复用 auth_backfill_acl 逻辑：admin=owner、
     其余现有用户=viewer、幂等、先备份 _auth）；
  4. 输出启用方式、初始账号、备份位置、回滚方式。

用法：
  python app/enable_team_mode.py                          # 默认 admin，交互输口令
  python app/enable_team_mode.py --admin-user zhang       # 指定管理员名
  set IR_HUNTER_INIT_PASSWORD=xxxxxx                      # 口令经环境变量（推荐，不落历史）
  python app/enable_team_mode.py --dry-run                # 只打印计划不写
  python app/enable_team_mode.py --auth-dir D:\\tmp\\auth  # 覆盖鉴权目录（测试隔离）
  python app/enable_team_mode.py --cases-root D:\\tmp\\cases

约束：纯标准库；不写任何口令；只写 _auth（users.json/case_acl.json + 备份）；
      不改 _cases 案件内容；ACL 迁移与 auth_backfill_acl 语义完全一致。
"""
import argparse
import getpass
import os
import sys

# 让脚本可独立运行：把 app/ 加入 sys.path 以 import auth_layer / auth_backfill_acl
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from auth_layer import AUTH_DIR, JsonStore, AuthLayer, ROLES  # noqa: E402
import auth_backfill_acl as _bf  # noqa: E402


def _default_auth_dir() -> str:
    """默认鉴权目录：IR_HUNTER_AUTH_DIR 环境变量 > app/_auth（与 auth_layer.AUTH_DIR 一致）。"""
    env = os.environ.get("IR_HUNTER_AUTH_DIR")
    if env:
        return env
    return AUTH_DIR


def _default_cases_root() -> str:
    """默认案件根：app/_cases（与 ir_ui 默认一致）。"""
    return os.path.join(_HERE, "_cases")


def _ensure_auth_dir(auth_dir: str) -> None:
    """确保鉴权目录存在。"""
    os.makedirs(auth_dir, exist_ok=True)
    # 目录应可写（校验权限，防止后续写失败）
    if not os.access(auth_dir, os.W_OK):
        print("ERROR: 鉴权目录不可写：%s" % auth_dir)
        sys.exit(2)


def _has_users(store: JsonStore) -> bool:
    """是否已有用户。"""
    return bool(store.list_users())


def _create_admin(store: JsonStore, auth_dir: str,
                  admin_user: str, admin_role: str, dry_run: bool) -> bool:
    """创建初始管理员。返回是否已确保存在（True=存在/已创建，False=失败）。"""
    # 校验角色合法
    if admin_role not in ROLES:
        print("ERROR: 未知角色「%s」，合法值：%s" % (admin_role, "/".join(ROLES)))
        return False

    if _has_users(store):
        print("提示：鉴权目录已有用户，跳过创建初始管理员（不覆盖现有账号）。")
        # 已有用户，但若不存在指定 admin_user，提示（脚本不自动创建，避免覆盖）
        if not store.get_user(admin_user):
            print("提示：用户「%s」不存在。可用 auth_layer 的 create_user 或"
                  " 启动后经 /api/auth/users 创建。" % admin_user)
        return True

    # 无用户：创建初始管理员
    if dry_run:
        print("DRY-RUN：将创建管理员「%s」（角色=%s）—— 不实际写。" % (admin_user, admin_role))
        return True
    pwd = os.environ.get("IR_HUNTER_INIT_PASSWORD")
    if not pwd:
        try:
            pwd = getpass.getpass("初始管理员「%s」口令（≥8 位）：" % admin_user)
        except (EOFError, KeyboardInterrupt):
            print("\nERROR: 未提供口令，取消。")
            return False
    if len(pwd) < 8:
        print("ERROR: 口令至少 8 位（Q-D 决策）。")
        return False

    auth = AuthLayer(auth_dir)
    ok, err = auth.create_user(admin_user, pwd, admin_role)
    if ok:
        print("已创建管理员：%s（角色=%s）" % (admin_user, admin_role))
        return True
    print("ERROR: 创建管理员失败：%s" % err)
    return False


def _run_acl_migration(auth_dir: str, cases_root: str, dry_run: bool) -> int:
    """执行 ACL 迁移（复用 auth_backfill_acl 逻辑）。返回回填/跳过计数。"""
    store = JsonStore(auth_dir)
    users = store.list_users()
    if not users:
        print("提示：无用户，跳过 ACL 迁移（无用户可分配）。")
        return 0, 0, None

    case_ids = _bf.list_case_ids(cases_root)
    if not case_ids:
        print("提示：案件根「%s」下无可迁移案件。" % cases_root)
        return 0, 0, None

    existing_acl = store.list_acl()
    filled = skipped = 0
    for cid in case_ids:
        cur = existing_acl.get(cid, {})
        if cur:
            skipped += 1
            continue
        try:
            acl = _bf.build_acl_for_case(users, cid, None)
        except ValueError as e:
            print("ERROR: %s：%s" % (cid, e))
            return filled, skipped, None
        if acl is None:
            skipped += 1
            continue
        if not dry_run:
            store.set_case_acl(cid, acl)
        filled += 1

    bak = None
    if not dry_run and filled > 0:
        bak = _bf.backup_auth(auth_dir)
    return filled, skipped, bak


def main() -> int:
    ap = argparse.ArgumentParser(description="团队模式（auth on）一键启用")
    ap.add_argument("--auth-dir", default=None,
                    help="鉴权目录（默认 IR_HUNTER_AUTH_DIR 或 app/_auth）")
    ap.add_argument("--cases-root", default=None,
                    help="案件根（默认 app/_cases）")
    ap.add_argument("--admin-user", default="admin",
                    help="初始管理员用户名（默认 admin）")
    ap.add_argument("--admin-role", default="admin",
                    help="初始管理员角色（默认 admin；合法值：%s）" % "/".join(ROLES))
    ap.add_argument("--dry-run", action="store_true",
                    help="只打印计划不写")
    args = ap.parse_args()

    auth_dir = os.path.abspath(args.auth_dir or _default_auth_dir())
    cases_root = os.path.abspath(args.cases_root or _default_cases_root())

    print("== 团队模式一键启用 ==")
    print("鉴权目录 : %s" % auth_dir)
    print("案件根   : %s" % cases_root)
    print("模式     : %s" % ("DRY-RUN（不写）" if args.dry_run else "执行"))
    print()

    # 1. 确保鉴权目录存在
    if not args.dry_run:
        _ensure_auth_dir(auth_dir)

    # 2. 创建初始管理员
    store = JsonStore(auth_dir)
    if not _create_admin(store, auth_dir, args.admin_user, args.admin_role, args.dry_run):
        return 2

    # 3. ACL 迁移
    print()
    print("== 老案件 ACL 迁移 ==")
    filled, skipped, bak = _run_acl_migration(auth_dir, cases_root, args.dry_run)
    print("回填: %d  跳过: %d" % (filled, skipped))
    if bak:
        print("已备份 _auth -> %s" % bak)

    # 4. 输出启用方式 / 回滚
    print()
    print("== 启用方式 ==")
    print("  启动命令：python app/ir_ui.py --cases-root %s --port 8765 --auth on" % cases_root)
    print("  初始账号：%s（角色=%s）" % (args.admin_user, args.admin_role))
    print("  鉴权目录：%s" % auth_dir)
    print()
    print("== 回滚方式（回到单机）==")
    print("  启动命令：python app/ir_ui.py --cases-root %s --port 8765  （不带 --auth，默认 off）" % cases_root)
    print("  _auth 目录数据保留不动，再次 --auth on 时复用。")
    if args.dry_run:
        print()
        print("DRY-RUN：未写任何数据。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
