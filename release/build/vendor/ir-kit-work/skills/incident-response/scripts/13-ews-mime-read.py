#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""13-ews-mime-read.py —— Exchange EWS 直读邮件完整 MIME，并对 §2 七条一致性判据出初判（来源 V-1686）。

用途：现场拿到一个邮箱凭据后，把「哪一封邮件」从日志里的 id 变成**可核验的原始邮件**：
      FindItem（按主题/时间定位）→ GetItem(`IncludeMimeContent=true`) → Base64 解码 → 解析头/附件/链接。

用法：
    export EWS_USER='user@example.com' EWS_PASS='***'      # 不落库，仅进程环境
    python 13-ews-mime-read.py --host 10.0.0.10 --port 444 --list
    python 13-ews-mime-read.py --host 10.0.0.10 --port 444 --subject "发票" --out out/
    python 13-ews-mime-read.py --selftest                   # 离线自检解析器，不联网

端口怎么选（★ 实测）：
  · **444 = Exchange Back End**，EWS 虚拟目录常在此可用；443 前端在部分环境握手失败（schannel/SEC_E_INVALID_TOKEN），
    此时换 444 往往直接通 —— 两者都以 `SOAPAction` + NTLM 调用同一套 EWS。
  · 认证：NTLM（`requests_ntlm`）。EWS 虚拟目录需 `WSSecurityAuthentication`/NTLM 之一开启。

输出：
  · 每封：Received 跳数、关键头是否存在（`Authentication-Results` / `Received-SPF` / `X-MS-Exchange-Organization-*`）
  · 附件：文件名 / 声明 MIME / **实际魔数** / 大小 / sha256 —— 声明与魔数不符即判据 5 命中
  · 链接：`href` 与显示文本的 **host 分别提取** —— 不一致即判据 6 命中
  · 七条判据初判表（详见 §2 / §13.9.10）

★★ 三个实测坑（都会让人误判「判据都不可用」）：
  1. **MimeContent 可能是空正文**：若返回的 MIME 在 `MIME-Version` 后直接结束、`HasAttachments=false`，
     先怀疑**投递端用了 LF 行尾**（Python `EmailMessage.as_bytes()` 默认 policy 产 `\n`）。
     Exchange 会回 250 收下，却把正文与附件整段丢弃，只留头部 —— 见 V-1686。
     本脚本检测到此形态会打印 `[WARN] MIME_BODY_EMPTY`。
  2. **`Content-Type` 参数可能被剥掉**（`text/plain` 无 `charset`），不要据此判断「原邮件没有编码」。
  3. **`Return-Path` 恒被 SMTP 信封改写**：发件方在头里写的 `Return-Path` 会被丢弃，值等于 `MAIL FROM`。
     判据 4 只能拿它比 `From`，不能当成「发件方自述」。

退出码：0 = 全部解析完成；2 = 参数/凭据缺失；3 = 未命中邮件；4 = 依赖缺失。
"""
import argparse
import base64
import email
import email.header
import email.policy
import hashlib
import io
import json
import os
import re
import sys

MAGIC = [
    (b"MZ", "PE/MZ (Windows 可执行)"),
    (b"%PDF", "PDF"),
    (b"PK\x03\x04", "ZIP/OOXML"),
    (b"\xd0\xcf\x11\xe0", "OLE2 (旧 Office)"),
    (b"\x7fELF", "ELF"),
    (b"Rar!", "RAR"),
    (b"\x1f\x8b", "GZIP"),
    (b"{\\rtf", "RTF"),
]

NS = (
    'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
    'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
    'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"'
)

KEY_HEADERS = [
    "Authentication-Results", "Received-SPF", "ARC-Seal", "ARC-Message-Signature",
    "DKIM-Signature", "DomainKey-Signature",
    "X-MS-Exchange-Organization-AuthAs", "X-MS-Exchange-Organization-AuthSource",
    "X-MS-Exchange-Organization-Antispam-Report", "X-MS-Exchange-Organization-SCL",
    "X-MS-Exchange-Organization-Network-Message-Id",
    "X-MS-Exchange-Organization-AVStamp-Enterprise",
    "X-Forefront-Antispam-Report",
    "X-Mailer", "X-Originating-IP", "X-Priority",
    "From", "Return-Path", "Reply-To", "Date", "Message-ID", "Subject",
]


def magic_of(data):
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    return "未知/未识别"


def hdr(msg, name):
    v = msg.get(name)
    if v is None:
        return None
    return re.sub(r"\s+", " ", str(v)).strip()


def analyze(raw, subject_hint=""):
    """解析一封原始 MIME，输出结构化判定。纯函数，可离线自检。"""
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    subj_raw = hdr(msg, "Subject") or subject_hint
    try:
        subj_show = str(email.header.make_header(email.header.decode_header(subj_raw)))
    except Exception:
        subj_show = subj_raw
    out = {
        "subject": subj_show,
        "subject_raw": subj_raw,
        "bytes": len(raw),
        "headers": {},
        "received": [],
        "attachments": [],
        "links": [],
        "warnings": [],
    }
    for h in KEY_HEADERS:
        out["headers"][h] = hdr(msg, h)

    for v in msg.get_all("Received") or []:
        out["received"].append(re.sub(r"\s+", " ", str(v)).strip()[:240])

    # ---------- 附件 ----------
    for part in msg.walk():
        fn = part.get_filename()
        if not fn:
            continue
        payload = part.get_payload(decode=True) or b""
        out["attachments"].append({
            "filename": str(email.header.make_header(email.header.decode_header(fn))),
            "declared_type": part.get_content_type(),
            "disposition": (part.get("Content-Disposition") or "").split(";")[0].strip().lower(),
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "magic": magic_of(payload),
            "head8_hex": payload[:8].hex(),
        })

    # ---------- 链接 ----------
    htmls, texts = [], []
    for part in msg.walk():
        ct = part.get_content_type()
        if ct not in ("text/html", "text/plain"):
            continue
        try:
            body = part.get_payload(decode=True).decode(
                part.get_content_charset() or "utf-8", "replace")
        except Exception:
            continue
        (htmls if ct == "text/html" else texts).append(body)

    for page in htmls:
        for m in re.finditer(r'<a\s+[^>]*href="([^"]+)"[^>]*>(.*?)</a>', page, re.S | re.I):
            href = m.group(1)
            shown = re.sub(r"<[^>]+>", "", m.group(2)).strip()
            out["links"].append({
                "href": href,
                "shown_text": shown,
                "href_host": re.sub(r"^[a-z]+://", "", href).split("/")[0].split(":")[0],
                "shown_host": (re.sub(r"^[a-z]+://", "", shown).split("/")[0].split(":")[0]
                               if "://" in shown else None),
                "source": "html",
            })
    for body in texts:
        for m in re.finditer(r"https?://[^\s<>\"']+", body):
            u = m.group(0)
            out["links"].append({
                "href": u, "shown_text": u,
                "href_host": re.sub(r"^[a-z]+://", "", u).split("/")[0],
                "shown_host": None, "source": "text",
            })

    # ---------- 空正文告警（V-1686）----------
    body_len = 0
    for part in msg.walk():
        if part.get_content_maintype() == "text" and not part.get_filename():
            body_len += len(part.get_payload(decode=True) or b"")
    out["body_bytes"] = body_len
    if body_len == 0 and not out["attachments"]:
        out["warnings"].append(
            "MIME_BODY_EMPTY: 正文与附件均为空 —— 先查投递端行尾（须 CRLF）与 Content-Transfer-Encoding，"
            "再怀疑 EWS；见 V-1686")

    # ---------- 七条判据初判 ----------
    ar = out["headers"].get("Authentication-Results") or ""
    ar_l = ar.lower()

    def grab(key):
        m = re.search(r"\b%s=(\w+)" % key, ar_l)
        return m.group(1) if m else None

    from_dom = None
    fh = out["headers"].get("From") or ""
    if "@" in fh:
        from_dom = fh.split("@")[-1].strip("> \t")

    j = {}
    j["1_时序"] = {"received_count": len(out["received"]),
                   "date": out["headers"].get("Date"),
                   "top_received": out["received"][0] if out["received"] else None}
    j["2_认证结果"] = {"has_ar": bool(ar), "spf": grab("spf"),
                       "dkim": grab("dkim"), "dmarc": grab("dmarc"),
                       "auth_as": out["headers"].get("X-MS-Exchange-Organization-AuthAs")}
    j["3_DMARC对齐"] = {"from_domain": from_dom,
                        "dmarc_header_from": (re.search(r"header\.from=([^\s;]+)", ar, re.I).group(1)
                                              if re.search(r"header\.from=([^\s;]+)", ar, re.I) else None),
                        "has_dmarc": "dmarc=" in ar_l}
    j["4_身份三域"] = {"from": out["headers"].get("From"),
                       "return_path": out["headers"].get("Return-Path"),
                       "reply_to": out["headers"].get("Reply-To")}
    j["5_附件三重"] = [{"filename": a["filename"], "declared": a["declared_type"],
                        "magic": a["magic"], "mismatch":
                        not (a["declared_type"].endswith("/pdf") and a["magic"] == "PDF")
                        and a["magic"] != "未知/未识别"} for a in out["attachments"]]
    j["6_链接"] = [{"href_host": l["href_host"], "shown_host": l["shown_host"],
                    "mismatch": bool(l["shown_host"] and l["shown_host"] != l["href_host"])}
                   for l in out["links"]]
    j["7_客户端痕迹"] = {k: out["headers"].get(k)
                         for k in ("X-Mailer", "X-Originating-IP", "X-Priority")}
    out["judgements"] = j
    return out


# ---------------------------------------------------------------- EWS 传输层
def _soap(url, user, pwd, action, body):
    try:
        import requests
        import urllib3
        from requests_ntlm import HttpNtlmAuth
    except ImportError as e:
        print("缺少依赖：%s（pip install requests requests_ntlm）" % e)
        sys.exit(4)
    urllib3.disable_warnings()
    env = ('<?xml version="1.0" encoding="utf-8"?>'
           "<soap:Envelope %s><soap:Body>%s</soap:Body></soap:Envelope>" % (NS, body))
    return requests.post(
        url, auth=HttpNtlmAuth(user, pwd), verify=False, timeout=40,
        data=env.encode("utf-8"),
        headers={"Content-Type": "text/xml; charset=utf-8",
                 "SOAPAction": "http://schemas.microsoft.com/exchange/services/2006/messages/" + action})


def find_items(url, user, pwd, limit=50, folder="inbox"):
    body = ('<m:FindItem Traversal="Shallow">'
            "<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties>"
            '<t:FieldURI FieldURI="item:Subject"/><t:FieldURI FieldURI="item:DateTimeReceived"/>'
            '<t:FieldURI FieldURI="item:HasAttachments"/></t:AdditionalProperties></m:ItemShape>'
            '<m:IndexedPageItemView MaxEntriesReturned="%d" Offset="0" BasePoint="Beginning"/>'
            '<m:ParentFolderIds><t:DistinguishedFolderId Id="%s"/></m:ParentFolderIds>'
            "</m:FindItem>" % (limit, folder))
    r = _soap(url, user, pwd, "FindItem", body)
    if r.status_code != 200:
        raise RuntimeError("FindItem HTTP %s: %s" % (r.status_code, r.text[:300]))
    rows = []
    for blk in re.findall(r"<t:Message>.*?</t:Message>", r.text, re.S):
        i = re.search(r'<t:ItemId[^>]*Id="([^"]+)"', blk)
        s = re.search(r"<t:Subject>(.*?)</t:Subject>", blk, re.S)
        d = re.search(r"<t:DateTimeReceived>(.*?)</t:DateTimeReceived>", blk, re.S)
        h = re.search(r"<t:HasAttachments>(.*?)</t:HasAttachments>", blk, re.S)
        if i:
            rows.append({"item_id": i.group(1),
                         "subject": s.group(1) if s else "",
                         "received": d.group(1) if d else "",
                         "has_attachments": (h.group(1).lower() == "true") if h else None})
    rows.sort(key=lambda x: x["received"], reverse=True)
    return rows


def get_mime(url, user, pwd, item_id):
    body = ('<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>'
            '<t:IncludeMimeContent>true</t:IncludeMimeContent></m:ItemShape>'
            '<m:ItemIds><t:ItemId Id="%s"/></m:ItemIds></m:GetItem>' % item_id)
    r = _soap(url, user, pwd, "GetItem", body)
    if r.status_code != 200:
        raise RuntimeError("GetItem HTTP %s" % r.status_code)
    m = re.search(r"<t:MimeContent[^>]*>(.*?)</t:MimeContent>", r.text, re.S)
    if not m:
        raise RuntimeError("响应无 MimeContent（检查 IncludeMimeContent 与 EWS 权限）")
    return base64.b64decode(re.sub(r"\s+", "", m.group(1)))


# ---------------------------------------------------------------- 离线自检
SELFTEST_MIME = (
    b"Received: from mx.example.net by mbx.example.com; Fri, 1 Jan 2027 10:00:00 +0800\r\n"
    b"From: \"CEO\" <ceo@example.com>\r\n"
    b"To: user@example.com\r\n"
    b"Subject: =?utf-8?b?5rWL6K+V6YKu5Lu2?=\r\n"
    b"Date: Fri, 1 Jan 2027 12:00:00 +0800\r\n"
    b"Reply-To: <ceo@other.example>\r\n"
    b"Return-Path: <bounce@other.example>\r\n"
    b"X-Mailer: FakeMailer 1.0\r\n"
    b"X-Originating-IP: [203.0.113.9]\r\n"
    b"X-Priority: 1\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: multipart/mixed; boundary=\"B1\"\r\n"
    b"\r\n"
    b"--B1\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n"
    b"\r\n"
    b"<a href=\"http://evil.example.net/x\">https://portal.example.com/login</a>\r\n"
    b"--B1\r\n"
    b"Content-Type: application/pdf; name=\"invoice.pdf\"\r\n"
    b"Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n"
    b"Content-Transfer-Encoding: base64\r\n"
    b"\r\n"
    b"TVqQAAMAAAAEAAAA\r\n"
    b"--B1--\r\n"
)

SELFTEST_EXPECT = {
    "attachments": 1,
    "attachment_magic": "PE/MZ (Windows 可执行)",
    "link_mismatch": True,
    "reply_to": "ceo@other.example",
    "x_mailer": "FakeMailer 1.0",
}


def selftest():
    r = analyze(SELFTEST_MIME)
    checks = []

    def chk(name, got, want):
        ok = (got == want)
        checks.append((name, ok, got, want))

    chk("附件数", len(r["attachments"]), SELFTEST_EXPECT["attachments"])
    chk("附件魔数", r["attachments"][0]["magic"] if r["attachments"] else None,
        SELFTEST_EXPECT["attachment_magic"])
    chk("附件声明类型", r["attachments"][0]["declared_type"] if r["attachments"] else None,
        "application/pdf")
    chk("附件声明与魔数不符", r["judgements"]["5_附件三重"][0]["mismatch"]
        if r["judgements"]["5_附件三重"] else None, True)
    chk("链接 host 不一致", r["judgements"]["6_链接"][0]["mismatch"]
        if r["judgements"]["6_链接"] else None, SELFTEST_EXPECT["link_mismatch"])
    chk("Reply-To 提取", r["headers"]["Reply-To"].strip("<> "), SELFTEST_EXPECT["reply_to"])
    chk("X-Mailer 提取", r["headers"]["X-Mailer"], SELFTEST_EXPECT["x_mailer"])
    chk("无认证结果头", r["judgements"]["2_认证结果"]["has_ar"], False)
    chk("Received 跳数", r["judgements"]["1_时序"]["received_count"], 1)

    bad = [c for c in checks if not c[1]]
    for name, ok, got, want in checks:
        print("  [%s] %-18s got=%r want=%r" % ("PASS" if ok else "FAIL", name, got, want))
    # 反向样本：空正文必须触发告警
    empty = (b"From: a@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\n"
             b"Content-Type: text/plain\r\n\r\n")
    r2 = analyze(empty)
    warn_ok = any("MIME_BODY_EMPTY" in w for w in r2["warnings"])
    print("  [%s] %-18s（空正文告警）" % ("PASS" if warn_ok else "FAIL", "反向样本"))
    bad += [] if warn_ok else [("empty", False, None, None)]
    print("\n自检 %d/%d 通过" % (len(checks) + 1 - len(bad), len(checks) + 1))
    return 0 if not bad else 1


def main():
    ap = argparse.ArgumentParser(description="Exchange EWS 直读 MIME 并对七条判据出初判")
    ap.add_argument("--host", help="Exchange 主机（IP 或 FQDN）")
    ap.add_argument("--port", default="444", help="444=Back End（默认）/ 443=前端")
    ap.add_argument("--user", default=os.environ.get("EWS_USER", ""))
    ap.add_argument("--password", default=os.environ.get("EWS_PASS", ""))
    ap.add_argument("--subject", default="", help="按主题子串过滤（客户端侧匹配）")
    ap.add_argument("--limit", type=int, default=30)
    ap.add_argument("--list", action="store_true", help="只列邮件，不取 MIME")
    ap.add_argument("--out", default="", help="把每封结果写成 JSON 的目录")
    ap.add_argument("--selftest", action="store_true", help="离线自检解析器")
    a = ap.parse_args()

    if a.selftest:
        return selftest()
    if not a.host or not a.user or not a.password:
        print("需要 --host 与凭据（--user/--password 或 EWS_USER/EWS_PASS）")
        return 2

    url = "https://%s:%s/EWS/Exchange.asmx" % (a.host, a.port)
    print("[*] %s" % url)
    rows = find_items(url, a.user, a.password, limit=a.limit)
    if a.subject:
        rows = [r for r in rows if a.subject in (r["subject"] or "")]
    print("[*] 命中 %d 封" % len(rows))
    if not rows:
        return 3
    if a.list:
        for r in rows:
            print("  %s | att=%s | %s" % (r["received"], r["has_attachments"], r["subject"][:60]))
        return 0

    if a.out:
        os.makedirs(a.out, exist_ok=True)
    results = []
    for r in rows:
        try:
            raw = get_mime(url, a.user, a.password, r["item_id"])
        except Exception as e:
            print("[!] %s -> %s" % (r["subject"][:40], e))
            continue
        res = analyze(raw, r["subject"])
        res["received_at"] = r["received"]
        res["has_attachments_flag"] = r["has_attachments"]
        results.append(res)
        print("\n=== %s | %d bytes ===" % (res["subject"][:60], res["bytes"]))
        print("    Received 跳数=%d | body=%dB | AR=%s"
              % (len(res["received"]), res["body_bytes"],
                 "有" if res["judgements"]["2_认证结果"]["has_ar"] else "无"))
        for w in res["warnings"]:
            print("   [WARN] %s" % w)
        for at in res["attachments"]:
            flag = "★不符" if at["magic"] not in ("PDF", "未知/未识别") and at["declared_type"].endswith("pdf") else ""
            print("   附件 %s | 声明=%s | 魔数=%s %s | %dB"
                  % (at["filename"], at["declared_type"], at["magic"], flag, at["size"]))
        for lk in res["links"]:
            flag = " ★host不一致" if lk["shown_host"] and lk["shown_host"] != lk["href_host"] else ""
            print("   链接 href=%s shown=%s%s" % (lk["href_host"], lk["shown_host"], flag))
        if a.out:
            p = os.path.join(a.out, re.sub(r"[^\w.-]+", "_", res["subject"])[:60] + ".json")
            with io.open(p, "w", encoding="utf-8") as f:
                json.dump(res, f, ensure_ascii=False, indent=2)
    if a.out:
        with io.open(os.path.join(a.out, "_summary.json"), "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        print("\n[*] 结果写入 %s" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
