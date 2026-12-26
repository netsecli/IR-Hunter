# -*- coding: utf-8 -*-
"""v1.5.17 ④ 证据面覆盖看板 —— 把 coverage.classes 折算到 16 个关注面。

问题：账本里每类的 name 是模型自由文本（「内存」「磁盘」「注册表」「网络流量」
「邮件网关」…），跟向导里用户勾选的 16 个关注面（WZ_FACES）对不上，
于是「报告可不可信」在界面上看不出来：用户勾了 7 面，账本写 5 类，
到底哪几面根本没读，没人说得清。

做法：只在本模块维护一张「关注面 ← 类名关键词」映射，前端与报告都消费这里
算好的结果（/api/case 的 faces 字段、报告首段的缺口段），**不在 JS 里重复维护**。

状态口径（与门禁一致，只有三态 + 未记录）：
  read    已读   —— 账本里有匹配类且 state=read
  partial 部分读 —— 匹配到的最好状态是 partial
  skipped 已放弃 —— 匹配到的类全是 skipped（带原因）
  none    未覆盖 —— 账本里没有任何类匹配这个面（缺口，报告必须点名）
一个面被多个类覆盖时取最好的那个状态，原因取该状态的类的原因。
"""
from __future__ import annotations

# 16 个关注面：key 与 ui.html 的 WZ_FACES 完全同源（i18n 走 wz.face_<key>）
FACE_KEYS = ("proc", "net", "acct", "login", "persist", "task", "kernel", "mem",
             "files", "web", "db", "container", "mw", "log", "netdev", "win")

# 类名关键词 → 关注面（小写匹配，命中即算该面被账本提到）
FACE_MATCH = {
    "proc": ["进程", "线程", "process", "tasklist", "任务管理器"],
    "net": ["网络连接", "连接", "会话", "socket", "netstat", "端口", "外联", "流量", "pcap"],
    "acct": ["账号", "账户", "用户", "权限", "管理员组", "account", "user"],
    "login": ["登录", "登陆", "logon", "4624", "4625", "远程登录"],
    "persist": ["持久化", "自启", "启动项", "开机自启", "autorun", "run 键"],
    "task": ["定时任务", "计划任务", "任务计划", "cron", "scheduled task", "at 任务"],
    "kernel": ["内核", "模块", "驱动", "rootkit", "kernel", "ko 模块"],
    "mem": ["内存", "memory", "镜像", "dump", "进程内存"],
    "files": ["文件", "目录", "磁盘", "$mft", "usn", "文件系统", "分区"],
    "web": ["web", "站点", "网站", "网页", "iis", "apache", "nginx", "http"],
    "db": ["数据库", "mysql", "postgres", "mssql", "oracle", "sqlite", "db"],
    "container": ["容器", "docker", "k8s", "kube", "编排", "pod", "containerd"],
    "mw": ["中间件", "消息队列", "mq", "redis", "rabbit", "kafka", "tomcat", "jboss"],
    "log": ["日志", "evtx", "事件日志", "审计日志", "syslog"],
    "netdev": ["网卡", "路由", "网络设备", "防火墙", "iptables", "网段", "dns"],
    "win": ["windows", "注册表", "wmi", "powershell", "服务", "schtasks", "winrm"],
}

# 状态优先级：read > partial > skipped
_RANK = {"read": 3, "partial": 2, "skipped": 1, "none": 0}

FACE_LABEL = {
    "proc": "进程与线程", "net": "网络连接", "acct": "账号与权限", "login": "登录记录",
    "persist": "持久化项", "task": "定时任务", "kernel": "内核与模块", "mem": "内存与恶意特征",
    "files": "文件与目录", "web": "Web 服务与站点", "db": "数据库", "container": "容器与编排",
    "mw": "中间件与消息队列", "log": "系统与安全日志", "netdev": "网络设备与路由", "win": "Windows 特有面",
}


def _norm(s) -> str:
    return str(s or "").strip().lower()


def faces_of_class(name: str) -> list[str]:
    """一个账本类名命中哪些关注面（可能多个，如「注册表持久化」→ win+persist）。"""
    n = _norm(name)
    if not n:
        return []
    return [k for k in FACE_KEYS if any(kw in n for kw in FACE_MATCH.get(k, ()))]


def normalize_classes(coverage) -> list[dict]:
    """容错取 classes：模型把 coverage 传成数组也不崩（门禁场景 9 同样的容错口径）。"""
    if isinstance(coverage, list):
        items = coverage
    elif isinstance(coverage, dict):
        items = coverage.get("classes") or []
    else:
        items = []
    out = []
    for c in items if isinstance(items, list) else []:
        if not isinstance(c, dict):
            continue
        st = _norm(c.get("state"))
        if st not in ("read", "partial", "skipped"):
            # 认不出的状态一律按「没读到」处理：宁可报缺口，也不虚报已读
            st = "skipped"
        out.append({"name": str(c.get("name") or "").strip(), "state": st,
                    "depth": str(c.get("depth") or ""), "reason": str(c.get("reason") or "")})
    return out


def face_board(coverage) -> list[dict]:
    """16 个关注面逐面三态（未记录的算 none）。返回顺序与 FACE_KEYS 一致。"""
    classes = normalize_classes(coverage)
    board = []
    for k in FACE_KEYS:
        hit = [c for c in classes if k in faces_of_class(c["name"])]
        if not hit:
            board.append({"key": k, "state": "none", "reason": "", "classes": []})
            continue
        best = max(hit, key=lambda c: _RANK[c["state"]])
        # 原因优先取「该状态那条类」的原因/深度；同状态多条则拼接去重
        rs = []
        for c in hit:
            if c["state"] != best["state"]:
                continue
            t = c["reason"] or c["depth"]
            if t and t not in rs:
                rs.append(t)
        board.append({"key": k, "state": best["state"], "reason": "；".join(rs),
                      "classes": [c["name"] for c in hit]})
    return board


def board_stats(coverage) -> dict:
    """覆盖度数字：已读面数 ÷ 16。"""
    b = face_board(coverage)
    n = {s: sum(1 for x in b if x["state"] == s) for s in _RANK}
    total = len(FACE_KEYS)
    return {"read": n["read"], "partial": n["partial"], "skipped": n["skipped"],
            "none": n["none"], "total": total,
            "pct": int(n["read"] * 100.0 / total + 0.5) if total else 0}


def gap_lines(coverage, limit: int = 0) -> list[str]:
    """报告首段用：未覆盖 / 已放弃的面 + 原因。没有缺口返回空列表（报告不加这段）。"""
    out = []
    for x in face_board(coverage):
        if x["state"] == "read":
            continue
        label = FACE_LABEL.get(x["key"], x["key"])
        if x["state"] == "none":
            why = "账本未记录该面，本次没有取得证据"
        elif x["state"] == "partial":
            why = "只做了部分读取" + ("（%s）" % x["reason"] if x["reason"] else "")
        else:
            why = x["reason"] or "账本写「已放弃」但没写原因"
        tag = {"none": "未覆盖", "partial": "部分读", "skipped": "已放弃"}[x["state"]]
        out.append("- **%s**（%s）：%s" % (label, tag, why))
        if limit and len(out) >= limit:
            break
    return out


def extra_classes(coverage) -> list[str]:
    """账本里写了但折算不到 16 个关注面的类（如「邮件网关」），报告要照实列出。"""
    return [c["name"] for c in normalize_classes(coverage)
            if c["name"] and not faces_of_class(c["name"])]
