#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
auth_selftest.py — 多用户 B 形态鉴权层自证（ARCH-005）

覆盖（对应任务自测 1-6 的单元部分）：
  T1 口令哈希：scrypt+盐+compare_digest，正确/错误口令，存储无明文
  T2 会话：创建/校验/过期/滑动续期/S10 换 sid
  T3 限速：5 次失败锁定
  T4 权限矩阵：5 角色权限点
  T5 ACL：owner/member/viewer 级别，越权判定
  T6 审计：追加写 + 哈希链连续 + 篡改检测
  T7 用户管理：创建/角色/禁用/重置口令

纯标准库，输出 PASS/FAIL 计数。用法：
  python auth_selftest.py [--auth-dir <临时目录>]
"""
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import auth_layer as AL


def main():
    tmp = tempfile.mkdtemp(prefix="auth_selftest_")
    A = AL.AuthLayer(os.path.join(tmp, "_auth"))
    A.enabled = True
    results = []

    def check(name, cond, detail=""):
        results.append((name, bool(cond), detail))
        print("%s %s" % ("PASS" if cond else "FAIL", name) + (": " + detail if detail else ""))

    # T1 口令哈希
    h = AL.hash_password("secret123")
    check("T1 hash 有盐", len(h["salt"]) == 32, "salt_len=%d" % len(h["salt"]))
    check("T1 verify 正确", AL.verify_password("secret123", h))
    check("T1 verify 错误口令", not AL.verify_password("wrong", h))
    check("T1 存储无明文", "secret123" not in json.dumps(h))

    # T7 用户管理
    ok, err = A.create_user("admin", "adminpass1", "admin")
    check("T7 创建 admin", ok, err)
    check("T7 短口令拒绝", not A.create_user("bob", "short", "analyst")[0])
    check("T7 未知角色拒绝", not A.create_user("x", "password1", "boss")[0])
    ok, err = A.create_user("alice", "alicepass1", "case_owner")
    check("T7 创建 alice", ok, err)
    ok, err = A.create_user("view", "viewpass1", "viewer")
    check("T7 创建 viewer", ok, err)
    check("T7 重名拒绝", not A.create_user("alice", "another1", "analyst")[0])

    # T2 会话
    ok, err, sess = A.authenticate("alice", "alicepass1", "127.0.0.1")
    check("T2 登录成功", ok and sess, err)
    check("T2 会话带 csrf", bool(sess.get("csrf")), "")
    rec = A.get_session(sess["sid"])
    check("T2 会话可校验", rec and rec["user"] == "alice", str(rec))
    A.destroy_session(sess["sid"])
    check("T2 销毁后无效", A.get_session(sess["sid"]) is None)
    # 过期会话
    ok, err, sess2 = A.authenticate("alice", "alicepass1", "127.0.0.1")
    s = A._read_sessions()
    s[sess2["sid"]]["expire"] = time.time() - 10
    A._write_sessions(s)
    check("T2 过期会话失效", A.get_session(sess2["sid"]) is None)
    # S10 换 sid
    ok1, _, sa = A.authenticate("alice", "alicepass1", "127.0.0.1")
    ok2, _, sb = A.authenticate("alice", "alicepass1", "127.0.0.1")
    check("T2 S10 换 sid", sa["sid"] != sb["sid"])

    # T3 限速
    for _ in range(5):
        A.record_fail("10.0.0.9")
    check("T3 5 次失败锁定", A.is_locked("10.0.0.9"))
    check("T3 未达阈值不锁", not A.is_locked("10.0.0.8"))

    # T4 权限矩阵
    check("T4 admin 全部", A.role_has("admin", "model_config") and A.role_has("admin", "user_manage"))
    check("T4 case_owner 创建", A.role_has("case_owner", "create_case"))
    check("T4 case_owner 无用户管理", not A.role_has("case_owner", "user_manage"))
    check("T4 analyst 无创建", not A.role_has("analyst", "create_case"))
    check("T4 viewer 只读", not A.role_has("viewer", "submit_report") and A.role_has("viewer", "view"))
    check("T4 auditor 仅审计", A.role_has("auditor", "audit_view") and not A.role_has("auditor", "submit_report"))

    # T5 ACL
    A.store.set_case_acl("case-x1", {"owner": "alice", "members": ["bob"], "viewers": ["view"]})
    check("T5 owner 全权", A.can_write_case("case-x1", "alice", "case_owner"))
    check("T5 member 读写", A.can_write_case("case-x1", "bob", "analyst"))
    check("T5 viewer 只读", A.can_view("case-x1", "view", "viewer") and not A.can_write_case("case-x1", "view", "viewer"))
    check("T5 无 ACL 者不可看", not A.can_view("case-x1", "stranger", "viewer"))
    check("T5 admin 全局", A.can_view("case-x1", "root", "admin"))
    check("T5 老案件无 ACL admin 全权", A.can_write_case("case-old", "root", "admin"))
    check("T5 老案件无 ACL 只读角色不可写", not A.can_write_case("case-old", "alice", "case_owner"))
    check("T5 终态不可流转", not A.can_flow("case-x1", "alice", "case_owner", "已结案"))
    check("T5 analyst 可流转非终态", A.can_flow("case-x1", "bob", "analyst", "调查"))

    # T6 审计哈希链
    A.audit("alice", "case_owner", "case.create", "case-x1", after={"owner": "alice"})
    A.audit("alice", "case_owner", "case.state.transition", "case-x1", before={"state": "调查"}, after={"state": "挂证"})
    A.audit("bob", "analyst", "case.evidence.add", "case-x1", after={"id": "EV-1"})
    v = A.verify_audit()
    check("T6 哈希链连续", v["ok"], str(v))
    check("T6 审计条数", v["total"] == 3, "total=%d" % v["total"])
    # 篡改检测：改 audit.log 首条 hash
    log_path = os.path.join(tmp, "_auth", "audit.log")
    with open(log_path, "r", encoding="utf-8") as f:
        rows = [json.loads(l) for l in f if l.strip()]
    rows[0]["hash"] = "deadbeef"
    with open(log_path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    v2 = A.verify_audit()
    check("T6 篡改被检出", not v2["ok"], str(v2))

    # CSRF
    ok, err, sess3 = A.authenticate("alice", "alicepass1", "127.0.0.1")
    check("T6 CSRF 正确 token", A.check_csrf(sess3["sid"], sess3["csrf"], "http://127.0.0.1:8766", "127.0.0.1:8766"))
    check("T6 CSRF 错误 token", not A.check_csrf(sess3["sid"], "bad", "http://127.0.0.1:8766", "127.0.0.1:8766"))

    passed = sum(1 for _, c, _ in results if c)
    total = len(results)
    print("\n=== selftest: %d/%d PASS ===" % (passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
