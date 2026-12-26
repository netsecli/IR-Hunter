# -*- coding: utf-8 -*-
"""v1.5.24 正式应急响应报告模型（六章）——Word 报告与网页「研判报告」页签共用同一份数据。

章节固定（对齐用户提供的正式报告模板）：
  一、事件概述 / 二、应急响应过程 / 三、事件影响评估 /
  四、安全建议与改进措施 / 五、结论 / 六、附件
所有内容来自案件真实数据（结论提交 / 攻击时间线 / 证据 / 审计链 / 产物 / 覆盖账本）；
缺数据就写「模型报告未给出…」，不编造。

块类型（网页与 Markdown 共用）：
  {"t":"p","text":...} {"t":"list","items":[...]} {"t":"table","head":[...],"rows":[[...]]}
  {"t":"note","text":...} {"t":"sub","text":...} {"t":"img","src":...,"alt":...}
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time

_STATE_LABEL = {"confirmed": "已证实", "suspected": "高度可疑", "unverified": "待验证"}
_CONTAIN = ("止血", "遏制", "隔离", "阻断", "禁用", "封禁", "停用", "断开", "下线")
_RECOVER = ("恢复", "回滚", "重建", "还原")
_HARDEN = ("长期", "加固", "改进", "策略", "备份", "审计", "培训", "更新", "升级",
           "补丁", "收敛", "完善", "建立", "制度", "规范")
_IMPACT_CATS = [
    ("3.1", "业务影响", ("业务", "可用", "中断", "停机", "不可用")),
    ("3.2", "数据影响", ("数据", "泄露", "外泄", "文件", "记录", "数据库")),
    ("3.3", "系统影响", ("系统", "主机", "进程", "网络", "注册表", "持久化", "服务", "端口")),
    ("3.4", "安全影响", ("账号", "权限", "口令", "密码", "安全", "攻击", "风险", "漏洞")),
]


def _read_json(p):
    try:
        with open(p, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:                                       # noqa: BLE001
        return {}


def _explicit_evid(d):
    return (_read_json(os.path.join(d, "out", "evidences.json")).get("items") or [])


def _task_fields(task):
    out = {}
    for ln in str(task or "").splitlines():
        m = re.match(r"^\s*【([^】]+)】\s*(.*)$", ln)
        if m and m.group(1) not in out:
            out[m.group(1)] = m.group(2).strip()
    return out


def _sha16(p):
    try:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except Exception:                                       # noqa: BLE001
        return "—"


def _txt(s, n=240):
    s = str(s or "").strip().replace("\r", " ").replace("\n", " ")
    return s if len(s) <= n else s[:n - 1] + "…"


def _has(x, kws):
    return any(k in str(x) for k in kws)


def _claim_lines(claims):
    out = []
    for c in claims:
        if not isinstance(c, dict):
            continue
        st = _STATE_LABEL.get(c.get("state"), str(c.get("state") or "待验证"))
        cs = [str(x) for x in (c.get("cites") or []) if str(x).strip()]
        txt = str(c.get("text") or "").strip() or "（未填写结论正文）"
        out.append("【%s】%s%s" % (st, txt, ("（引用：%s）" % ", ".join(cs)) if cs else ""))
    return out


def _remote_state(audit):
    recs = audit or []

    def _is_remote(r):
        t = str(r.get("tool") or "")
        if t == "ir_remote_run":
            return True
        if t == "tool.remote":
            return str((r.get("args") or {}).get("tool") or "") == "ir_remote_run"
        return False

    rem = [r for r in recs if _is_remote(r)]
    ex = any((r.get("args") or {}).get("execute") is True for r in rem) or any(
        str(r.get("tool") or "") == "tool.remote"
        and int((r.get("args") or {}).get("code") or 0) == 0 for r in rem)
    return bool(rem), ex


def build(root, cid, d, det, template="full"):
    """返回正式报告模型。det = case_detail 的中间数据。"""
    det = det or {}
    full = template != "brief"
    sub = det.get("submit") if isinstance(det.get("submit"), dict) else {}
    run = det.get("run") if isinstance(det.get("run"), dict) else {}
    audit = det.get("audit") or []
    claims = sub.get("claims") if isinstance(sub.get("claims"), list) else []
    attacks = det.get("attack_events") or []
    advice = det.get("advice") or []
    impact = det.get("impact") or []
    evid = _explicit_evid(d) or (det.get("evidences_auto") or [])
    files = det.get("files") or []
    faces = det.get("faces") or []
    chain_svg = det.get("chain_svg") or ""
    fields = _task_fields(run.get("task"))
    target = fields.get("目标机") or "—"
    sysname = fields.get("目标机系统") or "—"
    ts_list = [str(x.get("ts") or "") for x in audit if x.get("ts")]
    t0 = ts_list[0] if ts_list else str(run.get("at") or "—")
    t1 = ts_list[-1] if ts_list else str(run.get("at") or "—")
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    cN = sum(1 for c in claims if isinstance(c, dict) and c.get("state") == "confirmed")
    sN = sum(1 for c in claims if isinstance(c, dict) and c.get("state") == "suspected")
    uN = len([c for c in claims if isinstance(c, dict)]) - cN - sN

    # ---------------- 一、事件概述 ----------------
    alert = _read_json(os.path.join(d, "alert.json"))
    if alert and (alert.get("source") or alert.get("id") or alert.get("rule")):
        discover = "由告警接入自动创建案件：来源 %s，告警编号 %s，检测规则 %s。" % (
            alert.get("source") or "—", alert.get("id") or "—", alert.get("rule") or "—")
    else:
        discover = "由平台用户发起排查（新建或续查案件）。任务描述：%s" % (
            fields.get("现场情况") or fields.get("产出要求") or "（未填写）")
    brief = []
    _site = str(fields.get("现场情况") or "").strip().rstrip("。；;")
    if _site:
        brief.append("现场情况：%s。" % _site)
    brief.append("排查目标：%s；系统：%s；排查首个记录 %s，末条记录 %s。" % (target, sysname, t0, t1))
    if claims:
        brief.append("本次排查共运行 %s 步、调用工具 %s 次，提交 %d 条结论（已证实 %d、高度可疑 %d、待验证 %d）。"
                     % (run.get("turn") or "—", run.get("tool_calls") or len(audit), len(claims), cN, sN, uN))
    else:
        brief.append("模型未提交结论；本报告如实汇总已采集的证据与运行记录。")
    ch1 = [
        {"no": "1.1", "title": "事件发现时间", "blocks": [
            {"t": "p", "text": "以本次排查首个记录时间为准：%s；末条记录：%s。" % (t0, t1)}]},
        {"no": "1.2", "title": "事件发现方式", "blocks": [{"t": "p", "text": discover}]},
        {"no": "1.3", "title": "事件简要描述", "blocks": [{"t": "p", "text": " ".join(brief)}]},
        {"no": "1.4", "title": "关键结论",
         "blocks": ([{"t": "list", "items": _claim_lines(claims)}] if claims
                    else [{"t": "p", "text": "模型未提交结论。本报告仅汇总已采集证据与运行记录。"}])},
    ]

    # ---------------- 二、应急响应过程 ----------------
    team_rows = [
        ["排查发起", "平台用户", "新建/续查案件、填写现场情况、授权允许执行类工具"],
        ["研判分析", "猎影·应急响应工具箱（AI 助手）", "检索判据、调用工具、汇总结论并提交交付检验"],
        ["现场取证", "工具容器 → 目标机（经授权通道）", "执行采集脚本并把产物回收到案件 out/"],
        ["报告整理", "平台报告模板", "按案件真实数据自动整理 Markdown / Word 报告"],
    ]
    run_txt = ("完成并收口" if run.get("ok") else ("未完成：%s" % (run.get("reason") or "未通过交付检验")))
    pre = []
    if fields.get("关注证据面"):
        pre.append("关注证据面：%s。" % fields["关注证据面"])
    if attacks:
        pre.append("首要攻击发现（攻击入口线索）：%s。" % _txt(attacks[0].get("title"), 200))
    if claims:
        pre.append("已形成 %d 条结论：已证实 %d、高度可疑 %d、待验证 %d。" % (len(claims), cN, sN, uN))
    if not pre:
        pre.append("暂无初步评估数据。")
    contain = [x for x in advice if _has(x, _CONTAIN)]
    recover = [x for x in advice if _has(x, _RECOVER)]
    hard = [x for x in advice if _has(x, _HARDEN) and x not in contain and x not in recover]
    short = [x for x in advice if x not in hard]
    b24 = [{"t": "sub", "text": "2.4.1 攻击时间线"}]
    if attacks:
        rows = []
        for a in attacks:
            cs = [str(x) for x in (a.get("cites") or []) if str(x).strip()]
            rows.append([str(a.get("time") or "—"), _txt(a.get("title"), 240), ", ".join(cs) or "—"])
        b24.append({"t": "table", "head": ["时间", "事件", "证据引用"], "rows": rows})
        if all(not a.get("time") for a in attacks):
            b24.append({"t": "note", "text": "时间线来自报告「关键发现」小节解析（模型未提交结构化 timeline，时间为「—」）。"})
    else:
        b24.append({"t": "p", "text": "报告未给出攻击时间线（模型未提交 timeline，报告中也没有可解析的攻击发现）。"})
    b24.append({"t": "sub", "text": "2.4.2 证据清单"})
    if evid:
        lim = 30 if full else 8
        rows = []
        for i, e in enumerate(evid[:lim], 1):
            rows.append([str(e.get("id") or ("EV-%d" % i)), _txt(e.get("desc") or e.get("summary"), 160),
                         str(e.get("source") or "—"), str(e.get("ref") or "—")])
        b24.append({"t": "table", "head": ["编号", "证据说明", "来源", "引用"], "rows": rows})
        if len(evid) > lim:
            b24.append({"t": "note", "text": "共 %d 条证据，此处列出前 %d 条；完整清单见平台「证据」页签与证据包。" % (len(evid), lim)})
    else:
        b24.append({"t": "p", "text": "暂无可核对的结构化证据。"})
    b24.append({"t": "sub", "text": "2.4.3 攻击链路图"})
    if chain_svg:
        b24.append({"t": "p", "text": "本次已产出攻击链路图：`%s`（可在案件「产物」页签预览与下载）。" % chain_svg})
        try:
            rel_img = os.path.relpath(os.path.join(d, chain_svg), os.path.join(d, "out")).replace(os.sep, "/")
        except Exception:                                   # noqa: BLE001
            rel_img = ""
        if rel_img.lower().endswith((".svg", ".png", ".jpg", ".jpeg")):
            b24.append({"t": "img", "src": rel_img, "alt": "图 2-1 攻击链路图",
                        "file": chain_svg})
    else:
        b24.append({"t": "p", "text": "本次**未产出攻击链路图**（原因：模型未调用 `ir_attack_path_diagram`）。"
                                        "正文里的攻击链判断只有文字叙述，没有图可以核对。"})
    chain_ok = sub.get("chain_ok")
    b24.append({"t": "sub", "text": "2.4.4 排查过程"})
    b24.append({"t": "p", "text": "本次排查共运行 %s 步、调用工具 %s 次；审计链记录 %d 条（提交时校验：%s）。"
                                  "完整调用顺序见 audit.json 与平台「运行记录」页签。"
                                  % (run.get("turn") or "—", run.get("tool_calls") or len(audit), len(audit),
                                     "完好" if chain_ok else ("损坏" if chain_ok is False else "未校验"))})
    # 2.6 验证与测试
    read_n = sum(1 for f in faces if f.get("state") == "read")
    part_n = sum(1 for f in faces if f.get("state") == "partial")
    skip_n = sum(1 for f in faces if f.get("state") == "skipped")
    none_n = sum(1 for f in faces if f.get("state") == "none")
    gate_code = sub.get("code")
    gate_txt = ("放行（code 0）" if gate_code == 0 else
                ("未提交" if gate_code is None else "被拦截（code %s：%s）" % (gate_code, sub.get("reason") or "")))
    ver = [
        "交付检验：%s" % gate_txt,
        "证据链校验：%s（链上记录 %d 条）" % ("完好" if chain_ok else ("损坏" if chain_ok is False else "未校验"), len(audit)),
        "结论提交：%d 条（已证实 %d / 高度可疑 %d / 待验证 %d）" % (len(claims), cN, sN, uN),
        "覆盖账本：16 个关注面已读 %d、部分读 %d、未覆盖 %d" % (read_n, part_n, none_n + skip_n),
        "证据条目：%d 条" % len(evid),
        "攻击链路图：%s" % ("已产出" if chain_svg else "未产出"),
    ]
    b26 = [{"t": "list", "items": ver}]
    cov = sub.get("coverage") if isinstance(sub.get("coverage"), dict) else {}
    gaps, extra = [], []
    try:
        import ir_faces as _F
        gaps, extra = _F.gap_lines(cov), _F.extra_classes(cov)
    except Exception:                                       # noqa: BLE001
        pass
    if gaps:
        b26.append({"t": "sub", "text": "证据面缺口（未覆盖 / 已放弃）"})
        b26.append({"t": "list", "items": list(gaps)})
        if extra:
            b26.append({"t": "p", "text": "账本中另有不属于 16 个关注面的类：%s。" % "、".join(extra)})
    rem_attempted, rem_exec = _remote_state(audit)
    if not rem_exec:
        b26.append({"t": "sub", "text": "本次未取得目标机证据"})
        _t = ("本次排查对目标机发起了远程采集，但工具只执行到演练（DRY-RUN）或未能登录目标机，"
              "上传 / 执行 / 回收均未发生。" if rem_attempted else "本次排查没有对目标机发起远程采集。")
        b26.append({"t": "p", "text": _t + " 以下正文中的现场证据来自平台自身运行环境，不能作为目标机的取证结论。"})
    ch2 = [
        {"no": "2.1", "title": "响应启动与团队分工", "blocks": [
            {"t": "table", "head": ["角色", "承担方", "职责"], "rows": team_rows},
            {"t": "p", "text": "本次排查运行结果：%s；步数 %s，工具调用 %s 次。" % (run_txt, run.get("turn") or "—", run.get("tool_calls") or len(audit))}]},
        {"no": "2.2", "title": "初步评估", "blocks": [{"t": "list", "items": pre}]},
        {"no": "2.3", "title": "遏制措施",
         "blocks": ([{"t": "list", "items": contain}] if contain else
                    [{"t": "p", "text": "模型报告未单独给出遏制措施（本次排查以只读取证为主，未执行隔离/阻断类变更）。"}])},
        {"no": "2.4", "title": "调查分析", "blocks": b24},
        {"no": "2.5", "title": "恢复措施",
         "blocks": ([{"t": "list", "items": recover}] if recover else
                    [{"t": "p", "text": "模型报告未给出恢复措施（本次未执行恢复/回滚类操作）。"}])},
        {"no": "2.6", "title": "验证与测试", "blocks": b26},
    ]

    # ---------------- 三、事件影响评估 ----------------
    buckets = {k: [] for k, _t, _ in _IMPACT_CATS}
    other = []
    for x in impact:
        placed = False
        for k, _t, kws in _IMPACT_CATS:
            if _has(x, kws):
                buckets[k].append(x)
                placed = True
                break
        if not placed:
            other.append(x)
    ch3 = []
    for k, title, _kws in _IMPACT_CATS:
        items = buckets[k]
        ch3.append({"no": k, "title": title, "blocks": (
            [{"t": "list", "items": items}] if items else [{"t": "p", "text": "模型报告未给出该项影响评估。"}])})
    if other:
        ch3.append({"no": "3.5", "title": "其他影响", "blocks": [{"t": "list", "items": other}]})
    if not impact:
        ch3.insert(0, {"no": "说明", "title": "总体", "blocks": [{"t": "p", "text": "模型报告未给出影响评估（报告正文没有「影响范围」小节）。"}]})

    # ---------------- 四、安全建议与改进措施 ----------------
    ch4 = [
        {"no": "4.1", "title": "短期建议（7 日内）",
         "blocks": ([{"t": "list", "items": short}] if short else
                    [{"t": "p", "text": "模型报告未给出短期处置建议。"}])},
        {"no": "4.2", "title": "长期改进措施",
         "blocks": ([{"t": "list", "items": hard}] if hard else
                    [{"t": "p", "text": "模型报告未单独给出长期改进措施。"}])},
    ]

    # ---------------- 五、结论 ----------------
    ch5 = [{"t": "p", "text": "本次排查共提交 %d 条结论：已证实 %d 条、高度可疑 %d 条、待验证 %d 条；交付检验：%s。"
                               % (len(claims), cN, sN, uN, gate_txt)}]
    if claims:
        ch5.append({"t": "list", "items": _claim_lines([c for c in claims if isinstance(c, dict)
                                                          and c.get("state") in ("confirmed", "suspected")])})
    else:
        ch5.append({"t": "p", "text": "模型未提交结论，本报告不对事件性质下结论。"})

    # ---------------- 六、附件 ----------------
    desc_map = {
        "报告.md": "模型提交的报告正文", "报告.退回.md": "交付检验退回稿",
        "报告.草稿.md": "未通过交付检验时保存的草稿", "audit.json": "审计链（工具调用记录）",
        "run.json": "运行记录", "last_submit.json": "结论与覆盖账本",
        "报告.docx": "交付 Word 报告", "报告.svg": "攻击链路图（SVG）", "attack_path.svg": "攻击链路图（SVG）",
    }

    def _fdesc(name):
        if name in desc_map:
            return desc_map[name]
        if name.startswith("out/"):
            if name.endswith(".docx"):
                return "生成产物（Word 报告）"
            if name.endswith(".svg"):
                return "生成产物（攻击链路图）"
            return "采集/生成产物"
        return "案件文件"

    lim_f = 30 if full else 10
    if files:
        rows = []
        for i, f in enumerate(files[:lim_f], 1):
            rows.append(["F-%02d" % i, str(f.get("name") or ""), str(f.get("size", "—")), _fdesc(str(f.get("name") or ""))])
        b61 = [{"t": "files", "head": ["编号", "文件名", "大小 (B)", "说明"], "rows": rows}]
        if len(files) > lim_f:
            b61.append({"t": "note", "text": "共 %d 个文件，此处列出前 %d 个；其余见案件「产物」页签与证据包。" % (len(files), lim_f)})
    else:
        b61 = [{"t": "p", "text": "案件目录没有可列出的文件。"}]
    ok_c, issues = None, []
    try:
        import sys as _sys
        _gp = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "gate_proto")
        if _gp not in _sys.path:
            _sys.path.insert(0, _gp)
        import gate_proto as _G
        ok_c, issues, _ = _G.chain_verify(os.path.join(d, "audit.json"))
    except Exception:                                       # noqa: BLE001
        ok_c = None
    first_h = str((audit[0] or {}).get("hash") or "")[:16] if audit else "—"
    last_h = str((audit[-1] or {}).get("hash") or "")[:16] if audit else "—"
    chain_now = ("完好" if ok_c else ("损坏（%s）" % "；".join(issues[:3]) if ok_c is False else "未校验"))
    b62 = [{"t": "p", "text": "审计链复核：%s，共 %d 条记录；首条 hash %s，末条 hash %s。"
                               % (chain_now, len(audit), first_h or "—", last_h or "—")}]
    lim_s = 12 if full else 6
    sha_rows = []
    for f in files[:lim_s]:
        nm = str(f.get("name") or "")
        sz = f.get("size")
        if not nm:
            continue
        if isinstance(sz, int) and sz > 100 * 1024 * 1024:
            sha = "（文件过大，未内嵌哈希）"
        else:
            sha = _sha16(os.path.join(d, nm))
        sha_rows.append([nm, str(sz if sz is not None else "—"), sha])
    if sha_rows:
        b62.append({"t": "table", "head": ["文件", "大小 (B)", "SHA256（前 16 位）"], "rows": sha_rows})
    remed = [r for r in audit if str(r.get("tool") or "").startswith("ir_remediate")]
    if remed:
        ch63 = "本次排查在审计链中记录了 %d 次处置执行调用（ir_remediate_*），具体变更见 audit.json。" % len(remed)
    else:
        ch63 = ("本次排查以只读取证与研判为主；平台未调用整改/处置执行类工具（ir_remediate_*），"
                "未在目标机执行删除、停启服务或修改配置等变更操作。")
    if rem_attempted:
        ch63 += " 远程执行类调用 %d 次，均为经授权的采集脚本，记录见 audit.json。" % len(
            [r for r in audit if str(r.get("tool") or "") in ("ir_remote_run", "tool.remote")])
    ch6 = [
        {"no": "6.1", "title": "附件清单", "blocks": b61},
        {"no": "6.2", "title": "证据完整性校验", "blocks": b62},
        {"no": "6.3", "title": "处置过程数据变更声明", "blocks": [{"t": "p", "text": ch63}]},
        {"no": "6.4", "title": "报告使用说明", "blocks": [{"t": "p", "text":
            "本报告由「猎影·应急响应工具箱」按案件真实数据自动整理（生成时间：%s）。结论分三态："
            "已证实（有链上证据支撑）、高度可疑、待验证；所有证据可按引用 seq 在 audit.json 与 out/ 产物中回溯核对。"
            "本报告供内部应急响应使用，对外披露前请由案件负责人复核。" % now}]},
    ]

    meta = [
        ["报告名称", "%s 应急响应报告" % cid],
        ["报告编号", "IR-%s" % cid],
        ["报告日期", time.strftime("%Y-%m-%d")],
        ["目标主机", "%s；系统：%s" % (target, sysname)],
        ["排查时间", "%s 至 %s" % (t0, t1)],
        ["生成方式", "平台自动整理（模板：%s）" % ("正式版" if full else "简版")],
        ["密级", "内部资料"],
    ]
    # ★ v1.5.26 案件简报：打开案件先看一屏简报（结论/关键发现/影响/建议/关键数字）
    _claim_list = [c for c in claims if isinstance(c, dict)]
    _lead, _lead_state = "", ""
    for _c in _claim_list:
        if _c.get("state") == "confirmed" and str(_c.get("text") or "").strip():
            _lead, _lead_state = str(_c.get("text")).strip(), "confirmed"
            break
    if not _lead:
        for _c in _claim_list:
            if str(_c.get("text") or "").strip():
                _lead, _lead_state = str(_c.get("text")).strip(), str(_c.get("state") or "")
                break
    def _short_span(a, b):
        a = str(a or "").replace("T", " "); b = str(b or "").replace("T", " ")
        if len(a) >= 16 and len(b) >= 16 and a[:10] == b[:10]:
            return "%s %s–%s" % (a[:10], a[11:16], b[11:16])
        return "%s 至 %s" % (a[:16], b[:16])
    _host = str(target or "").split("（")[0].strip() or "—"
    _osn = str(sysname or "").split("（")[0].strip() or "—"
    _run_txt = "%s 步 / %s 次工具调用" % (run.get("turn") or "—", run.get("tool_calls") or len(audit))
    _cov_txt = "%d/%d 面已读" % (read_n, (len(faces) or 16))
    brief = {
        "verdict": _lead,
        "verdict_state": _lead_state,
        "counts": {"confirmed": cN, "suspected": sN, "unverified": uN, "total": len(_claim_list)},
        "target": _host,
        "os": _osn,
        "time_span": _short_span(t0, t1),
        "run": _run_txt,
        "gate": gate_txt,
        "evidence_total": len(evid),
        "coverage": _cov_txt,
        "facts": [
            ["目标主机", "%s；系统：%s" % (target, sysname)],
            ["排查时间", "%s 至 %s" % (t0, t1)],
            ["运行", "%s 步 / %s 次工具调用" % (run.get("turn") or "—", run.get("tool_calls") or len(audit))],
            ["交付检验", gate_txt],
            ["证据", "%d 条" % len(evid)],
            ["覆盖", "%d/%d 面已读" % (read_n, (len(faces) or 16))],
        ],
        "findings": [str(a.get("title") or "") for a in attacks if str(a.get("title") or "").strip()][:5],
        "findings_total": len(attacks),
        "impact": [str(x) for x in impact if str(x).strip()][:5],
        "impact_total": len(impact),
        "advice": [str(x) for x in advice if str(x).strip()][:5],
        "advice_total": len(advice),
        "chain_svg": chain_svg,
    }
    return {
        "brief": brief,
        "title": "网络安全应急响应报告",
        "meta": meta,
        "generated_at": now,
        "template": template,
        "target": target,
        "chapters": [
            {"no": "一", "title": "事件概述", "subs": ch1},
            {"no": "二", "title": "应急响应过程", "subs": ch2},
            {"no": "三", "title": "事件影响评估", "subs": ch3},
            {"no": "四", "title": "安全建议与改进措施", "subs": ch4},
            {"no": "五", "title": "结论", "subs": [{"no": "", "title": "", "blocks": ch5}]},
            {"no": "六", "title": "附件", "subs": ch6},
        ],
        "summary": {"claims": len(claims), "confirmed": cN, "suspected": sN, "unverified": uN},
    }


def _md_cell(s):
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def _md_block(b, out):
    t = b.get("t")
    if t == "p":
        out.append(str(b.get("text") or ""))
        out.append("")
    elif t == "sub":
        out.append("**%s**" % str(b.get("text") or ""))
        out.append("")
    elif t == "note":
        out.append("> %s" % str(b.get("text") or ""))
        out.append("")
    elif t == "list":
        for it in (b.get("items") or []):
            out.append("- %s" % str(it))
        out.append("")
    elif t in ("table", "files"):
        head = b.get("head") or []
        rows = b.get("rows") or []
        if not head:
            return
        out.append("| %s |" % " | ".join(_md_cell(h) for h in head))
        out.append("|%s|" % "|".join("---" for _ in head))
        for r in rows:
            cells = [_md_cell(c) for c in (list(r) + [""] * len(head))[:len(head)]]
            out.append("| %s |" % " | ".join(cells))
        out.append("")
    elif t == "img":
        src = str(b.get("src") or "")
        alt = str(b.get("alt") or "")
        if src:
            out.append("![%s](%s)" % (alt, src))
            out.append("")


def to_markdown(model):
    """把报告模型渲染为 Markdown（供 generate_report 写 md / 喂给 docx 转换器）。"""
    out = ["# %s" % str((model or {}).get("title") or "网络安全应急响应报告"), ""]
    meta = (model or {}).get("meta") or []
    if meta:
        out += ["| 项目 | 内容 |", "|---|---|"]
        for r in meta:
            out.append("| %s | %s |" % (_md_cell(r[0]), _md_cell(r[1])))
        out.append("")
    for ch in (model or {}).get("chapters") or []:
        out.append("## %s、%s" % (ch.get("no") or "", ch.get("title") or ""))
        out.append("")
        for sb in ch.get("subs") or []:
            if sb.get("title"):
                out.append("### %s %s" % (sb.get("no") or "", sb.get("title") or ""))
                out.append("")
            for b in sb.get("blocks") or []:
                _md_block(b, out)
    return "\n".join(out).rstrip() + "\n"
