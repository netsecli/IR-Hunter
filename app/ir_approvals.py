# -*- coding: utf-8 -*-
"""v1.5.43 多人协作②：高危执行「第二人审批」存储（纯标准库）。

落盘：<auth_dir>/approvals.json（与 users.json / case_acl.json 同目录，0600）。
状态机：pending → approved | rejected；approved → used | expired。
批准后 TTL_SEC 内有效；只有申请人本人能用这条批准发起一次带 allow_exec 的运行。
"""
import json
import os
import secrets
import threading
import time

TTL_SEC = 30 * 60
LOCK = threading.RLock()
_FMT = "%Y-%m-%dT%H:%M:%S"


def _path(auth_dir):
    return os.path.join(auth_dir, "approvals.json")


def _load(auth_dir):
    try:
        with open(_path(auth_dir), "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def _save(auth_dir, items):
    os.makedirs(auth_dir, exist_ok=True)
    p = _path(auth_dir)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(items, f, ensure_ascii=False, indent=2)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


def _now_iso(t=None):
    return time.strftime(_FMT, time.localtime(t))


def _refresh(it, now=None):
    """把过期未用的 approved 标成 expired（就地）。"""
    now = time.time() if now is None else now
    if it.get("status") == "approved" and it.get("expires_at"):
        try:
            exp = time.mktime(time.strptime(it["expires_at"], _FMT))
        except ValueError:
            exp = 0
        if now > exp:
            it["status"] = "expired"
    return it


def list_for(auth_dir, case_id=None):
    with LOCK:
        items = [_refresh(dict(x)) for x in _load(auth_dir)]
        if case_id:
            items = [x for x in items if x.get("case_id") == case_id]
        items.sort(key=lambda x: x.get("requested_at") or "", reverse=True)
        return items


def get(auth_dir, aid):
    with LOCK:
        for x in _load(auth_dir):
            if x.get("id") == aid:
                return _refresh(dict(x))
    return None


def create(auth_dir, case_id, reason, user, role=""):
    with LOCK:
        items = _load(auth_dir)
        rec = {
            "id": "AP-" + secrets.token_hex(4),
            "case_id": case_id,
            "kind": "exec",
            "reason": reason,
            "requested_by": user,
            "requested_role": role,
            "requested_at": _now_iso(),
            "status": "pending",
            "decided_by": "", "decided_at": "", "decision_note": "",
            "expires_at": "", "used_at": "", "used_by": "",
        }
        items.append(rec)
        _save(auth_dir, items)
        return rec


def decide(auth_dir, aid, decider, decision, note=""):
    """decision: approve | reject。返回 (ok, err, rec)。"""
    if decision not in ("approve", "reject"):
        return False, "decision 只能是 approve 或 reject", None
    with LOCK:
        items = _load(auth_dir)
        for x in items:
            if x.get("id") != aid:
                continue
            _refresh(x)
            if x.get("status") != "pending":
                return False, "该申请已处理（当前状态：%s）" % x.get("status"), x
            if x.get("requested_by") == decider:
                return False, "不能审批自己发起的申请（需要另一名成员）", x
            x["status"] = "approved" if decision == "approve" else "rejected"
            x["decided_by"] = decider
            x["decided_at"] = _now_iso()
            x["decision_note"] = note
            if decision == "approve":
                x["expires_at"] = _now_iso(time.time() + TTL_SEC)
            _save(auth_dir, items)
            return True, "", x
    return False, "找不到该审批申请", None


def usable_for(auth_dir, case_id, user):
    """给 /api/run 用：该用户在该案件是否有【已批准、未过期】的执行审批。"""
    with LOCK:
        items = [_refresh(dict(x)) for x in _load(auth_dir)]
        for x in items:
            if (x.get("case_id") == case_id and x.get("status") == "approved"
                    and x.get("requested_by") == user):
                return x
    return None


def consume(auth_dir, aid, user):
    with LOCK:
        items = _load(auth_dir)
        for x in items:
            if x.get("id") == aid and x.get("status") == "approved":
                x["status"] = "used"
                x["used_at"] = _now_iso()
                x["used_by"] = user
                _save(auth_dir, items)
                return x
    return None
