#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
auth_backfill_acl.py — 老案件 ACL 回填迁移（多用户 B 形态 P0）
==================================================================
用途：开启鉴权（--auth on）之前，给已存在的案件回填 ACL 记录。
背景：现有 9 个案件没有 ACL 记录；按 ARCH-005 §3.3，无 ACL 老案件默认
      仅 admin 全权 + 其他角色只读可看。开启鉴权后若想给非 admin 用户
      分配 owner/member 权限，必须先回填 ACL。

规则（Chief 拍板）：
  * 扫描 _cases 下所有「非隐藏」案件目录（跳过 .hidden* / .bak* 前缀，
    且有 run.json 或 case_state.json —— 测试/遗留目录两者皆无不算案件）。
  * admin 角色用户 = owner；其余现有用户 = viewer（只读）。
  * 可选 --owner <username>：把该用户指定为 owner（覆盖 admin=owner 规则，
    该用户须存在且非 admin，否则报错）。
  * 已存在 ACL 记录的案件：跳过（幂等）。
  * 写前把 _auth 目录备份为 _auth.bak-YYYYMMDD-HHMMSS（仅真实回填时）。
  * --dry-run：只打印不写。

用法：
  python auth_backfill_acl.py                    # 真实回填（用默认 AUTH_DIR）
  python auth_backfill_acl.py --dry-run          # 只打印不写
  python auth_backfill_acl.py --owner zhang      # 指定 zhang 为 owner
  IR_HUNTER_AUTH_DIR=D:\\tmp\\auth_test python auth_backfill_acl.py --dry-run

约束：纯标准库；不写任何口令；不改 _cases 案件内容（只写 _auth/case_acl.json）。
"""
import argparse
import os
import shutil
import sys
import datetime

# 让脚本可独立运行：把 app/ 加入 sys.path 以 import auth_layer
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from auth_layer import AUTH_DIR, JsonStore  # noqa: E402


def _case_id_from_dir(d: str) -> str:
    """目录名即案件 id（_cases/<id>）。"""
    return os.path.basename(d)


def is_case_dir(path: str) -> bool:
    """是案件目录：非隐藏前缀 且 是真实案件（有 run.json 或 case_state.json）。

    隐藏/备份目录（.hidden* / .bak*）跳过；测试空壳目录（无 run.json 且
    无 case_state.json，如 auth-owner-x1）不算案件 —— 与 ir_ui.list_cases
    的「真实案件」语义一致（ir_ui 会列出所有非 . 目录，但这类空壳不应
    进入 ACL 回填，避免给测试数据写权限）。
    """
    name = os.path.basename(path)
    if name.startswith(".hidden") or name.startswith(".bak") or name.startswith("."):
        return False
    return (os.path.isfile(os.path.join(path, "run.json"))
            or os.path.isfile(os.path.join(path, "case_state.json")))


def list_case_ids(cases_root: str) -> list[str]:
    """列出所有案件 id（按名排序，确定性输出）。"""
    ids = []
    if not os.path.isdir(cases_root):
        return ids
    for entry in sorted(os.listdir(cases_root)):
        full = os.path.join(cases_root, entry)
        if os.path.isdir(full) and is_case_dir(full):
            ids.append(entry)
    return ids


def backup_auth(auth_dir: str) -> str | None:
    """备份 _auth 目录（仅当存在且非空）。返回备份路径或 None。"""
    if not os.path.isdir(auth_dir):
        return None
    if not any(os.scandir(auth_dir)):
        return None
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    parent = os.path.dirname(auth_dir.rstrip(os.sep))
    bak = os.path.join(parent, os.path.basename(auth_dir) + ".bak-" + ts)
    shutil.copytree(auth_dir, bak)
    return bak


def build_acl_for_case(users: list[dict], case_id: str,
                       owner_override: str | None = None) -> dict | None:
    """按规则构造该案件的 ACL。无任何用户可分配时返回 None。"""
    admins = [u["username"] for u in users if u.get("role") == "admin"]
    others = [u["username"] for u in users if u.get("role") != "admin"]

    if owner_override:
        if owner_override not in [u["username"] for u in users]:
            raise ValueError("--owner 用户「%s」不存在" % owner_override)
        if any(u["username"] == owner_override and u.get("role") == "admin"
               for u in users):
            raise ValueError("--owner 用户「%s」是 admin，无需指定" % owner_override)
        owner = owner_override
    else:
        # 默认：admin=owner；无 admin 时取第一个非 admin 为 owner（避免锁死）
        if admins:
            owner = admins[0]
        elif others:
            owner = others[0]
        else:
            return None

    # 其余用户：admin 之外的 admin 也作 viewer？——规则是「其余现有用户=viewer」，
    # admin 已在 owner 位；剩余 admin 也归 viewer（只读，管理员全局本就全权）。
    viewers = [u for u in others if u != owner]
    # 若指定 owner 且还有 admin 没当 owner，这些 admin 不放入 viewers（admin 全局全权，
    # 不需要 case ACL 条目）；但为清晰仍列出，不冲突。
    acl = {"owner": owner}
    if viewers:
        acl["viewers"] = sorted(viewers)
    if owner_override:
        # 指定 owner 时，admin 仍全权（can_view 对 admin 直接 True），无需写进 viewers
        pass
    return acl


def main() -> int:
    ap = argparse.ArgumentParser(description="老案件 ACL 回填迁移")
    ap.add_argument("--cases-root", default=None,
                    help="案件根目录（默认 app/_cases）")
    ap.add_argument("--auth-dir", default=None,
                    help="鉴权目录（默认 auth_layer.AUTH_DIR）")
    ap.add_argument("--owner", default=None,
                    help="指定该用户为 owner（须存在且非 admin）")
    ap.add_argument("--dry-run", action="store_true",
                    help="只打印不写")
    args = ap.parse_args()

    cases_root = args.cases_root or os.path.join(_HERE, "_cases")
    auth_dir = args.auth_dir or AUTH_DIR

    store = JsonStore(auth_dir)
    users = store.list_users()
    if not users:
        print("ERROR: 没有用户。请先用 --auth-init-admin 创建管理员，再迁移。")
        return 2

    case_ids = list_case_ids(cases_root)
    if not case_ids:
        print("WARN: 案件根「%s」下没有可迁移的案件（需非隐藏且是真实案件）。" % cases_root)
        return 1

    print("== 老案件 ACL 回填迁移 ==")
    print("案件根 : %s" % cases_root)
    print("鉴权目录: %s" % auth_dir)
    print("用户   : %s" % ", ".join(
        "%s(%s)" % (u["username"], u.get("role")) for u in users))
    print("模式   : %s" % ("DRY-RUN（不写）" if args.dry_run else "真实回填"))
    print("案件数 : %d" % len(case_ids))
    print()

    existing_acl = store.list_acl()
    filled = skipped = 0
    results = []

    for cid in case_ids:
        cur = existing_acl.get(cid, {})
        if cur:
            skipped += 1
            results.append((cid, "SKIP", "已有ACL owner=%s" % cur.get("owner", "?")))
            continue
        try:
            acl = build_acl_for_case(users, cid, args.owner)
        except ValueError as e:
            print("ERROR: %s：%s" % (cid, e))
            return 2
        if acl is None:
            results.append((cid, "SKIP", "无可用用户"))
            skipped += 1
            continue
        if not args.dry_run:
            store.set_case_acl(cid, acl)
        filled += 1
        results.append((cid, "FILL",
                        "owner=%s viewers=%s" % (
                            acl["owner"],
                            ",".join(acl.get("viewers", [])) or "-")))

    for cid, tag, detail in results:
        print("  %-12s %-6s %s" % (cid, tag, detail))

    print()
    print("== 汇总 ==")
    print("回填: %d  跳过: %d" % (filled, skipped))

    if not args.dry_run and filled > 0:
        bak = backup_auth(auth_dir)
        if bak:
            print("已备份 _auth -> %s" % bak)
        else:
            print("WARN: _auth 目录为空或不存在，未备份（首次回填无数据）。")
        print("ACL 已写入 %s" % os.path.join(auth_dir, "case_acl.json"))
    elif args.dry_run:
        print("DRY-RUN 未写任何数据。")
    else:
        print("无新回填（全部跳过或空），未写。")

    return 0


if __name__ == "__main__":
    sys.exit(main())
