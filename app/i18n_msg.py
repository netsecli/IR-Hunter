# -*- coding: utf-8 -*-
"""i18n_msg.py — IR-Hunter 后端消息双语（i18n I2）。

纯标准库、零第三方。集中承载后端对外错误/校验/提示文本的中英对照，
使 ir_ui.py 的 handler 无需散改——handler 仍传中文原文，由本模块按协商语言
返回对应英文（或原样中文）。审计 action 值、案件状态存储值等「数据」不在此翻译。

用法：
    from i18n_msg import negotiate, translate, LANGS, DEFAULT_LANG

    lang = negotiate(accept_lang_header, query_lang)   # 如 "en"
    msg  = translate("未登录", lang)                    # 英文或中文
    msg  = translate("自检失败：%s: %s" % (t, e), lang)  # 动态（模式匹配）

词典约定：
    MSG_EXACT   : key=中文原文（精确匹配），value={"en": 英文}
    MSG_PATTERN : list[(re_pattern, fmt_en)]，按顺序匹配已格式化的中文串，
                  用捕获组回填英文格式串（{0}/{1}... 位置占位）。
    ── 中文文案一个字不许改（验收过的），英文按产品经理术语表（docs/13）调整；
       术语表出来后只改本模块，不动 handler。
"""

from __future__ import annotations

import re

LANGS = ("zh", "en")
DEFAULT_LANG = "zh"


def negotiate(accept_lang: str = "", query_lang: str = "") -> str:
    """语言协商：?lang= 优先（覆盖 header）→ Accept-Language（q 值）→ 默认 zh。

    返回 LANGS 之一。`query_lang` 只认 zh/en 前缀（zh*→zh，en*→en）。
    Accept-Language 解析 q 值，取首选受支持语言；未知回落 DEFAULT_LANG。
    """
    # 1) 查询参数覆盖（?lang=en / ?lang=en-US）
    if query_lang:
        ql = query_lang.strip().lower()
        if ql.startswith("en"):
            return "en"
        if ql.startswith("zh"):
            return "zh"
        # 未知值不覆盖，继续协商
    # 2) Accept-Language：解析 q 值，选首选受支持
    if accept_lang:
        best_q = -1.0
        best = None
        for part in accept_lang.split(","):
            part = part.strip()
            if not part:
                continue
            pieces = part.split(";")
            tag = pieces[0].strip().lower()
            q = 1.0
            for p in pieces[1:]:
                p = p.strip()
                if p.startswith("q="):
                    try:
                        q = float(p[2:])
                    except ValueError:
                        q = 1.0
            if q <= best_q:
                continue
            if tag.startswith("en"):
                best, best_q = "en", q
            elif tag.startswith("zh"):
                best, best_q = "zh", q
        if best:
            return best
    # 3) 默认中文（用户拍板：强制中文，不跟随浏览器语言）
    return DEFAULT_LANG


# ── 精确匹配词典：key=中文原文（handler 传的原样），value={"en": 英文} ──
MSG_EXACT = {
    # 鉴权
    "未登录": {"en": "Not logged in"},
    "权限不足": {"en": "Permission denied"},
    "CSRF 校验失败": {"en": "CSRF validation failed"},
    "缺少 Bearer API Key": {"en": "Missing Bearer API Key"},
    "API Key 无效/吊销/过期": {"en": "Invalid / revoked / expired API Key"},
    "鉴权未开启（--auth off）": {"en": "Authentication is disabled (--auth off)"},
    "鉴权未开启": {"en": "Authentication is disabled"},
    "需要 admin 权限": {"en": "Admin permission required"},
    "无查看权限": {"en": "No view permission"},
    "无创建权限": {"en": "No create permission"},
    "无导出权限": {"en": "No export permission"},
    "无写入权限": {"en": "No write permission"},
    "无审计权限": {"en": "No audit permission"},
    "案件不在访问范围": {"en": "Case is not in your access scope"},
    # 参数校验 / 通用错误
    "请求体必须是 JSON": {"en": "Request body must be JSON"},
    "请求体必须是 JSON 对象": {"en": "Request body must be a JSON object"},
    "label 不能为空": {"en": "label must not be empty"},
    "expires_days 必须是整数": {"en": "expires_days must be an integer"},
    "expires_days 不能为负": {"en": "expires_days must not be negative"},
    "状态非法": {"en": "Invalid state"},
    "未知操作": {"en": "Unknown operation"},
    "参数非法": {"en": "Invalid parameter"},
    "案件不存在": {"en": "Case not found"},
    "任务不存在": {"en": "Task not found"},
    "key 不存在": {"en": "API Key not found"},
    "key 不存在或已吊销": {"en": "API Key not found or already revoked"},
    "接口不存在": {"en": "Endpoint not found"},
    "scopes 必须是数组": {"en": "scopes must be an array"},
    "未知模板：%s": {"en": "Unknown template: {0}"},
    "未知格式：%s": {"en": "Unknown format: {0}"},
    # 限流
    "请求过于频繁，请稍后再试": {"en": "Too many requests, please try again later"},
    "登录请求过于频繁，请稍后再试": {
        "en": "Too many login requests, please try again later"},
    "登录失败次数过多，已锁定，请 15 分钟后再试": {
        "en": "Too many failed login attempts, account locked for 15 minutes"},
    # 报告生成
    "生成失败": {"en": "Generation failed"},
    "docx 生成失败": {"en": "DOCX generation failed"},
    "docx 生成脚本缺失：%s": {"en": "DOCX generation script missing: {0}"},
    "还没配置模型 —— 先在「模型配置」里保存": {
        "en": "Model not configured — save it in 'Model Configuration' first"},
    "自检失败：%s: %s": {"en": "Self-check failed: {0}: {1}"},
    # 案件操作
    "请至少写一句现场情况（4 字以上）": {
        "en": "Please write at least one sentence of field notes (4+ characters)"},
    # SOAR 告警接入（入站）
    "无告警接入权限": {"en": "No alert ingestion permission"},
    "缺少必填字段": {"en": "Missing required field"},
    "title 过长（≤200）": {"en": "title too long (≤200)"},
    "非法 severity": {"en": "Invalid severity"},
    "asset 必须是对象": {"en": "asset must be an object"},
    "rule 必须是对象": {"en": "rule must be an object"},
    "请求体过大（上限 2MB）": {"en": "Request body too large (limit 2MB)"},
    "案件名不合法": {"en": "Invalid case name"},
}


# ── 模式匹配：动态消息（已含 %s 插值），按序匹配 ──
MSG_PATTERN = [
    # 非法角色：%s
    (re.compile(r"^非法角色：(.+)$"),
     "Invalid role: {0}"),
    # %s 包含无效 CIDR：%s（字段, 非法值）
    (re.compile(r"^(.+?) 包含无效 CIDR：(.+)$"),
     "{0} contains invalid CIDR: {1}"),
    # 非法流转：%s → %s。合法流转：%s
    (re.compile(r"^非法流转：(.+?) → (.+?)。合法流转：(.+)$"),
     "Illegal transition: {0} → {1}. Allowed transitions: {2}"),
    # 未知状态「%s」，合法值：%s
    (re.compile(r"^未知状态「(.+?)」，合法值：(.+)$"),
     "Unknown state '{0}'. Allowed values: {1}"),
    # 案件「%s」已存在。新建不能覆盖旧案件：%s
    (re.compile(r"^案件「(.+?)」已存在。新建不能覆盖旧案件：(.+)$"),
     "Case '{0}' already exists. Creating a new case cannot overwrite an old one: {1}"),
    # 无法创建案件目录：%s（SOAR 告警接入）
    (re.compile(r"^无法创建案件目录：(.+)$"),
     "Cannot create case directory: {0}"),
    # 无法创建 inbound 目录：%s
    (re.compile(r"^无法创建 inbound 目录：(.+)$"),
     "Cannot create inbound directory: {0}"),
    # 无法写入告警原文：%s
    (re.compile(r"^无法写入告警原文：(.+)$"),
     "Cannot write alert raw: {0}"),
    # 无法写入 alert.json：%s
    (re.compile(r"^无法写入 alert.json：(.+)$"),
     "Cannot write alert.json: {0}"),
]


def translate(msg: str, lang: str = DEFAULT_LANG) -> str:
    """按语言翻译消息。lang="zh" 或未命中 → 原样返回（中文不改）。

    lang 只认 "en"（其余视为 zh）。动态消息先用 MSG_PATTERN 匹配并回填
    {0}/{1}... 捕获组，再走 MSG_EXACT 精确匹配。
    """
    if lang != "en":
        return msg
    # 1) 模式匹配（动态、含插值）
    for pat, fmt_en in MSG_PATTERN:
        m = pat.match(msg)
        if m:
            try:
                return fmt_en.format(*m.groups())
            except (IndexError, KeyError, ValueError):
                return msg
    # 2) 精确匹配
    hit = MSG_EXACT.get(msg)
    if hit:
        return hit["en"]
    # 3) 未命中 → 原样（中文）
    return msg


def supported_langs() -> list[str]:
    """/api/version 的 supported_langs 字段。"""
    return ["zh-CN", "en-US"]
