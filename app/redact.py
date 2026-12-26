#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
redact.py — 送模型前的脱敏层（纯标准库 · 可逆映射只存内存）

为什么必须有它
--------------
独立应用默认会把工具输出原样发给**云端模型**。取证输出里满是身份信息：
`C:\\Users\\zhangsan`、`DOMAIN\\li.si`、`PC-7F3A21`、内网域名、邮箱、口令串。
这些不是分析必需，删掉不影响结论，但一旦发出去就收不回来。

设计取舍（重要）
----------------
· **掩身份，留指标**：用户名 / 主机名 / 域名 / 邮箱 / 凭据 → 替换成稳定假名；
  进程名 / 服务名 / 端口 / IP / 时间戳 / 事件 ID → **保留**。
  理由：C2 的 IP 与端口是判据本身，掩了就没法分析；而"是谁的机器、哪个账号"与判据无关。
· **同一实体映射到同一假名**（user1 / host1 / mail1）：模型看到的多轮上下文才连贯，
  否则同一账号在两轮里变成两个名字，它会当成两个实体。
· **映射表只在内存**，不落盘、不进报告、不上传。
· strict 档额外把公网 IP 的末两段掩掉；normal 档保留。
"""
from __future__ import annotations

import re

# 保留但要注意：这些尽量按「长模式优先」的顺序执行
RE_USERPATH = re.compile(r"([A-Za-z]:\\Users\\)([^\\/\s\"']{1,40})", re.I)
RE_USERSLASH = re.compile(r"(/home/)([^/\s\"']{1,40})")
# ★ 前一个字符是反斜杠时不算域用户，否则 UNC 路径 `\\FS01\share` 会被切成「域\用户」（实测误伤）
RE_DOMAINUSER = re.compile(r"(?<!\\)\b([A-Z][A-Z0-9\-]{2,15})\\([A-Za-z0-9._\-]{1,40})\b")
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
RE_PHONE = re.compile(r"\b1[3-9]\d{9}\b")
RE_SK = re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b")
RE_KV_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key)\b"
    r"(\s*[:=]\s*)(\"?)([^\s\"',;]{3,})(\"?)")
RE_MACHINE = re.compile(r"\b(?:PC|WIN|DESKTOP|SERVER)-[A-Z0-9]{5,15}\b")
RE_FQDN = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9\-]{0,62}(?:\.[A-Za-z0-9\-]{1,63}){1,3}\b")
TLDS = {"local", "lan", "corp", "intra", "internal", "com", "cn", "net", "org",
        "com.cn", "net.cn", "example", "test", "localdomain"}
RE_UNC = re.compile(r"\\\\([A-Za-z0-9\-_]{2,32})\\")
RE_PUBIP = re.compile(r"\b((?!10\.)(?!127\.)(?!0\.)(?!169\.254\.)(?!192\.168\.)"
                      r"(?!172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")

KEEP_HOSTS = {"localhost"}


class Redactor:
    def __init__(self, mode: str = "normal"):
        self.mode = mode if mode in ("normal", "strict", "off") else "normal"
        self._map: dict[str, dict[str, str]] = {"user": {}, "host": {}, "mail": {}, "dom": {}}
        self.counts: dict[str, int] = {}

    # --- 稳定假名 -------------------------------------------------------
    def _alias(self, kind: str, raw: str) -> str:
        key = raw.lower()
        m = self._map[kind]
        if key not in m:
            m[key] = "%s%d" % (kind, len(m) + 1)
            self.counts[kind] = self.counts.get(kind, 0) + 1
        return m[key]

    def _bump(self, k: str, n: int = 1) -> None:
        self.counts[k] = self.counts.get(k, 0) + n

    # --- 主流程 ---------------------------------------------------------
    def apply(self, text: str) -> str:
        if self.mode == "off" or not text:
            return text

        # 1) 凭据类先清（避免被后面的规则切碎）
        def _sec(m):
            self._bump("secret")
            return "%s%s%s<REDACTED>%s" % (m.group(1), m.group(2), m.group(3), m.group(5))
        text = RE_KV_SECRET.sub(_sec, text)
        text = RE_SK.sub(lambda m: (self._bump("secret"), "<REDACTED-KEY>")[1], text)

        # 2) 用户目录 → 稳定假名（保留路径结构，模型仍能看懂「在用户目录下」）
        def _up(m):
            return m.group(1) + self._alias("user", m.group(2))
        text = RE_USERPATH.sub(_up, text)
        text = RE_USERSLASH.sub(lambda m: m.group(1) + self._alias("user", m.group(2)), text)

        # 3) DOMAIN\user → DOMAIN\<user1>（域也叫 host 假名）
        def _du(m):
            return self._alias("host", m.group(1)).upper() + "\\" + self._alias("user", m.group(2))
        text = RE_DOMAINUSER.sub(_du, text)

        # 4) 邮箱 / 手机 / 机器名 / UNC / FQDN
        text = RE_EMAIL.sub(lambda m: (self._alias("mail", m.group(0)) + "@example.invalid"), text)
        text = RE_PHONE.sub(lambda m: (self._bump("phone"), "<PHONE>")[1], text)
        text = RE_MACHINE.sub(lambda m: (self._alias("host", m.group(0))).upper(), text)
        text = RE_UNC.sub(lambda m: "\\\\" + self._alias("host", m.group(1)) + "\\", text)

        def _fq(m):
            s = m.group(0)
            last = s.rsplit(".", 1)[-1].lower()
            if last not in TLDS or s.lower() in KEEP_HOSTS or "." not in s:
                return s
            return self._alias("dom", s) + ".example.invalid"
        text = RE_FQDN.sub(_fq, text)

        # 5) strict：公网 IP 掩末两段（normal 保留，因为 IOC 要能分析）
        if self.mode == "strict":
            def _ip(m):
                self._bump("ip")
                return "%s.%s.*.*" % (m.group(1), m.group(2))
            text = RE_PUBIP.sub(_ip, text)

        return text

    def report(self) -> str:
        if not self.counts:
            return "未触发脱敏"
        return "、" .join("%s %d" % (k, v) for k, v in sorted(self.counts.items()))


if __name__ == "__main__":
    # 自测：粘一段样本进来就能看效果
    import sys
    sample = sys.stdin.read() if not sys.stdin.isatty() else (
        r"C:\Users\zhangsan\AppData\Local\Temp\a.ps1 CORP\xu4e3d.si PC-7F3A21 "
        "li.si@corp.example.com 13800138000 45.77.12.9:4444 10.0.0.5 api_key=sk-abcdefgh12345678")
    r = Redactor("normal")
    print(r.apply(sample))
    print("统计：" + r.report())
