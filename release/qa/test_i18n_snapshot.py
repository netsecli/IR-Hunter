#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i18n 快照门禁（静态，v1.5.58 起纳入 gate_ui_features.sh）。

回答的问题：切 EN 后还有没有被漏翻的「界面文案」？
不把「数据」算残留：案件标题 / 任务 / 报告正文 / IOC 值 / 审计对象 等来自接口或案件文件的数据
不在本门禁的判定范围内（它们本来就不该被翻译）。本门禁只盯「界面 chrome」：

  1. zh-CN / en-US 两个词典 key 是否一致（缺 key 会静默回退中文 → EN 界面出中文）
  2. HTML 里所有 data-i18n / data-i18n-html / data-i18n-title / data-i18n-ph / data-i18n-aria 的 key 是否存在
  3. 源码里 t('字面量 key') 的是否都在词典里（拼接前缀 role. / sys. 之类自动跳过）
  4. en-US 词典的值有没有夹带 CJK（白名单里的文件名标识除外）
  5. 静态 HTML 里未挂 data-i18n 的中文文本节点 / 中文 placeholder、title、aria-label
     （动态 JS 填充的节点按 id 白名单豁免，例如 spUserName 登录后会被 t() 覆盖）

用法：
  python3 release/qa/test_i18n_snapshot.py --file app/ui.html
  python3 release/qa/test_i18n_snapshot.py --base http://127.0.0.1:8083
退出码：0 全过；1 有残留/缺失。
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from html.parser import HTMLParser

CJK = re.compile(r"[\u4e00-\u9fff]")

# 由 JS 在登录后/渲染后改写的中文文本节点（不是漏翻）。key=元素 id。
DYN_TEXT_IDS = {
    "spUserName", "spUserRole", "spLoginState", "spLogout",
    "wbSync", "todoCount", "wzMode", "wzPermHint",
    "myPermRole",  # 由 renderMyPerms() 用 t('role.*') 填
    "btnLangToggle",  # applyI18n() 用 中/EN 两段 span 重写
}
# 品牌名 / 由 JS 填的 select 占位 option，允许保留中文
TEXT_ALLOW = {"猎影", "猎影 · IR-Hunter", "— 手动填写 —"}

# en-US 词典允许含 CJK 的 key（值里是平台真实文件名，属数据标识，不是没翻译）
EN_CJK_ALLOW = {
    "rdiff.empty": "报告版本对比空态，里面引用了真实文件名 报告.md / 报告-vN.md",
}

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
        "meta", "param", "source", "track", "wbr"}


def find_node():
    for c in (os.environ.get("NODE_BIN"), shutil.which("node"),
              os.path.expanduser("~/.local/bin/node"), "/usr/local/bin/node"):
        if c and os.path.exists(c):
            return c
    return None


def load_i18n(html_path, node):
    """用 Node 解析 `const I18N = {...};` 这个 JS 对象字面量（值里有转义，正则/JSON 都不可靠）。"""
    js = (
        "const fs=require('fs');const s=fs.readFileSync(process.argv[2],'utf8');"
        "const i=s.indexOf('const I18N = {');if(i<0)throw new Error('I18N not found');"
        "const j=s.indexOf('\\n};',i);const k=s.indexOf('{',i);"
        "const o=eval('('+s.slice(k,j+2)+')');process.stdout.write(JSON.stringify(o));"
    )
    fd, p = tempfile.mkstemp(suffix=".js")
    os.close(fd)
    try:
        with open(p, "w", encoding="utf-8") as f:
            f.write(js)
        r = subprocess.run([node, p, os.path.abspath(html_path)],
                           capture_output=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError("node 解析 I18N 失败: " + r.stderr.decode("utf-8", "ignore")[:300])
        return json.loads(r.stdout.decode("utf-8"))
    finally:
        try:
            os.remove(p)
        except OSError:
            pass


class StaticScan(HTMLParser):
    """静态 HTML：找没挂 data-i18n 的中文文本 / 中文占位属性。"""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []          # [(tag, attrs_dict, has_text_i18n)]
        self.text_hits = []
        self.attr_hits = []

    def _flags(self, tag, a):
        tx = ("data-i18n" in a) or ("data-i18n-html" in a)
        return tag, a, tx, tag in ("script", "style", "noscript", "title")

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in VOID:
            self._check_attrs(tag, a)
            return
        for k, dk in (("placeholder", "data-i18n-ph"), ("title", "data-i18n-title"),
                      ("aria-label", "data-i18n-aria")):
            val = a.get(k) or ""
            if CJK.search(val) and dk not in a and tag not in ("script", "style"):
                self.attr_hits.append((tag, k, a.get("id", ""), val[:70]))
        tup = (tag, a, ("data-i18n" in a) or ("data-i18n-html" in a),
               tag in ("script", "style", "noscript", "title"))
        self.stack.append(tup)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def _check_attrs(self, tag, a):
        for k, dk in (("placeholder", "data-i18n-ph"), ("title", "data-i18n-title"),
                      ("aria-label", "data-i18n-aria")):
            val = a.get(k) or ""
            if CJK.search(val) and dk not in a and tag not in ("script", "style"):
                self.attr_hits.append((tag, k, a.get("id", ""), val[:70]))

    def handle_data(self, data):
        t = data.strip()
        if not t or not CJK.search(t):
            return
        if any(s[3] for s in self.stack):
            return
        if any(s[2] for s in self.stack):
            return
        ids = {s[1].get("id") for s in self.stack if s[1].get("id")}
        if ids & DYN_TEXT_IDS:
            return
        if t in TEXT_ALLOW:
            return
        self.text_hits.append((t[:80], "/".join(s[0] for s in self.stack[-3:]), ",".join(sorted(ids))[:80]))


def load_text(args):
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            return f.read(), args.file
    url = args.base.rstrip("/") + "/"
    with urllib.request.urlopen(url, timeout=20) as r:
        return r.read().decode("utf-8", "replace"), url


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--file")
    g.add_argument("--base")
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()

    html, src = load_text(a)
    node = find_node()
    if not node:
        print("FAIL: 找不到 node，无法解析 I18N 词典（可设 NODE_BIN）")
        return 1
    tmp_page = None
    if a.file:
        html_path = a.file
    else:
        fd, tmp_page = tempfile.mkstemp(suffix=".html")
        os.close(fd)
        with open(tmp_page, "w", encoding="utf-8") as f:
            f.write(html)
        html_path = tmp_page
    try:
        I18N = load_i18n(html_path, node)
    finally:
        if tmp_page:
            try:
                os.remove(tmp_page)
            except OSError:
                pass
    zh = I18N.get("zh-CN") or {}
    en = I18N.get("en-US") or {}
    print("=" * 62)
    print("i18n 快照门禁 · 来源=%s" % src)
    print("=" * 62)
    fails = 0

    # 1. 词典 key 一致性
    only_zh = sorted(set(zh) - set(en))
    only_en = sorted(set(en) - set(zh))
    print("[%s] 词典 key 一致性: zh=%d en=%d；仅 zh 有 %d；仅 en 有 %d"
          % ("PASS" if not (only_zh or only_en) else "FAIL", len(zh), len(en), len(only_zh), len(only_en)))
    if only_zh or only_en:
        fails += 1
        print("      仅 zh:", only_zh[:20], " 仅 en:", only_en[:20])

    # 2. HTML 属性上的 data-i18n key 必须存在
    attrs = re.findall(r'data-i18n(?:-html|-title|-ph|-aria)?="([^"]+)"', html)
    miss2 = sorted({k for k in attrs if k not in zh or k not in en})
    print("[%s] data-i18n* 引用的 key: %d 处 / %d 个；缺失 %d"
          % ("PASS" if not miss2 else "FAIL", len(attrs), len(set(attrs)), len(miss2)))
    if miss2:
        fails += 1
        print("      缺失:", miss2[:30])

    # 3. t('字面量') 的 key 必须存在（跳过 "role." 这种拼接前缀）
    calls = re.findall(r"\bt\('([A-Za-z0-9_.\-]+)'", html)
    calls = [k for k in calls if not (k.endswith(".") or k.endswith("_"))]
    miss3 = sorted({k for k in calls if k not in zh or k not in en})
    print("[%s] t('key') 字面量引用: %d 处 / %d 个；缺失 %d"
          % ("PASS" if not miss3 else "FAIL", len(calls), len(set(calls)), len(miss3)))
    if miss3:
        fails += 1
        print("      缺失:", miss3[:30])

    # 4. EN 词典夹带 CJK（白名单除外）
    cjk_en = []
    for k, v in en.items():
        if isinstance(v, str) and CJK.search(v) and k not in EN_CJK_ALLOW:
            cjk_en.append((k, v[:80]))
    print("[%s] en-US 词典夹带中文: %d（白名单 %d 个）"
          % ("PASS" if not cjk_en else "FAIL", len(cjk_en), len(EN_CJK_ALLOW)))
    if cjk_en:
        fails += 1
        for k, v in cjk_en[:20]:
            print("      -", k, "=", v)

    # 5. 静态 HTML 残留（白名单 = JS 动态填充节点 + 品牌）
    p = StaticScan()
    p.feed(html)
    print("[%s] 静态中文文本节点残留: %d（动态节点白名单 %d 个 id）"
          % ("PASS" if not p.text_hits else "FAIL", len(p.text_hits), len(DYN_TEXT_IDS)))
    if p.text_hits:
        fails += 1
        for t, path, ids in p.text_hits[:20]:
            print("      - %r @ %s ids=%s" % (t, path, ids))
    print("[%s] 中文占位/提示属性未挂 i18n: %d"
          % ("PASS" if not p.attr_hits else "FAIL", len(p.attr_hits)))
    if p.attr_hits:
        fails += 1
        for x in p.attr_hits[:20]:
            print("      -", x)

    print("-" * 62)
    print("I18N_GATE: PASS=%s (词典 %d key；残留 UI 文本 %d；残留属性 %d；EN 词典中文 %d)"
          % ("YES" if fails == 0 else "NO", len(zh), len(p.text_hits), len(p.attr_hits), len(cjk_en)))
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
