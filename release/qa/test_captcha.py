#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v1.6.2 登录图形验证码单元测试（纯内存，不写磁盘、不启服务）。
v1.6.2：字形改为 5×7 向量 rect，SVG 不再含 <text>/答案文本；测试答案只从服务端内存取。"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "app"))
import auth_layer as A  # noqa: E402


def main():
    d = tempfile.mkdtemp(prefix="irh-captcha-ut-")
    L = A.AuthLayer(d)
    results = []

    def ck(name, cond, extra=""):
        results.append(bool(cond))
        print(("  [PASS] " if cond else "  [FAIL] ") + name + (" " + str(extra) if extra else ""))

    c = L.issue_captcha()
    code = L._captchas[c["id"]]["code"]
    ck("issue: 4 字符 code + id + ttl=120", len(code) == 4 and bool(c["id"]) and c["ttl"] == 120, code)
    ck("SVG 不含 <text> 文本节点（答案不可从 DOM 读）", "<text" not in c["svg"] and "</text>" not in c["svg"])
    ck("SVG 由字形 rect 组成（≥40 个）", c["svg"].count("<rect") >= 40, c["svg"].count("<rect"))
    ck("默认响应不回传 answer", "answer" not in c, list(c.keys()))

    old = os.environ.get("IR_HUNTER_CAPTCHA_TEST_ANSWER")
    os.environ["IR_HUNTER_CAPTCHA_TEST_ANSWER"] = "1"
    try:
        ct = L.issue_captcha()
        ck("测试实例旗标 IR_HUNTER_CAPTCHA_TEST_ANSWER=1 才回传 answer",
           ct.get("answer") == L._captchas[ct["id"]]["code"], ct.get("answer"))
        ck("测试 answer 验过", L.verify_captcha(ct["id"], ct["answer"])[0] is True)
    finally:
        if old is None:
            os.environ.pop("IR_HUNTER_CAPTCHA_TEST_ANSWER", None)
        else:
            os.environ["IR_HUNTER_CAPTCHA_TEST_ANSWER"] = old

    ok, err = L.verify_captcha(c["id"], code.lower())
    ck("正确验证码通过（大小写不敏感）", ok and err == "ok")
    ok2, err2 = L.verify_captcha(c["id"], code)
    ck("一次性：再次使用为 expired", (not ok2) and err2 == "expired")

    c2 = L.issue_captcha()
    ck("错误验证码 invalid", L.verify_captcha(c2["id"], "ZZZZ") == (False, "invalid"))
    code2 = L._captchas.get(c2["id"], {}).get("code", "")
    ck("错误后该挑战已消耗", L.verify_captcha(c2["id"], code2 or "AAAA")[1] == "expired")

    c3 = L.issue_captcha(ttl=-1)
    code3 = L._captchas[c3["id"]]["code"]
    ck("过期 ttl 为 expired", L.verify_captcha(c3["id"], code3) == (False, "expired"))
    ck("不存在的 id 为 expired", L.verify_captcha("no-such-id", "ABCD") == (False, "expired"))

    ok_n = sum(1 for x in results if x)
    print("CAPTCHA_UT pass=%d fail=%d RESULT=%s" % (ok_n, len(results) - ok_n,
                                                    "PASS" if ok_n == len(results) else "FAIL"))
    return 0 if ok_n == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
