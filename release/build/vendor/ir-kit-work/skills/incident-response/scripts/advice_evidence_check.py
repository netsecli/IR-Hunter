# -*- coding: utf-8 -*-
"""交付前检查：加固建议与改进建议必须挂本包实测判据号。

★ 为什么存在：本包的定位是「给建议」，而建议的价值全在**可反查**——
  每条建议都应当能点回某次真机实测（V-xxx）与对应能力（Axxx）。
  没有这条检查，报告里就会出现「建议开启 MFA」这种放之四海皆准的话术，
  与通用智能体没有区别，专家包的实测优势在交付物上**等于不存在**。

★ 判据号从哪来：本包 724 条能力项与 1579 条判据**全部来自真机实测**
  （v2.10.88 复核：361 个两列 A 行的描述 100% 带实测锚点；
  FV 里的「未实测」全部是子项/版本边界，不是整条）。所以要求挂号是合理的，
  不存在「确实没有依据」的合法情形 —— 给不出号就说明这条超出了本包覆盖范围。

用法：
  python scripts/advice_evidence_check.py 报告.md      # 退出码 1 = 不得交付
  python scripts/advice_evidence_check.py --selftest   # 自证（好/坏样本各一）

★ 覆盖三处建议落点：§7.4 加固表、§7.5 新增检测规则表、§八 改进建议列表。
"""
from __future__ import annotations

# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import io
import re
import sys

VID = re.compile(r"V-\d+")
AID = re.compile(r"\bA\d{2,}\b")
# 「监控 | 新增检测规则（见 7.5）」这类指向同篇其它节的行，允许用「见 7.5」代替判据号
SEE_OTHER = re.compile(r"见\s*7\.5")

SECTIONS = (
    ("§7.4 加固", re.compile(r"^###\s*7\.4"), re.compile(r"^#{2,3}\s")),
    ("§7.5 新增检测规则", re.compile(r"^###\s*7\.5"), re.compile(r"^#{2,3}\s")),
    ("§八 改进建议", re.compile(r"^##\s*八、"), re.compile(r"^##\s*九、")),
)


def _blocks(text):
    """按小节切分，返回 {节名: [行]}。"""
    lines = text.split("\n")
    out = {}
    for name, start, end in SECTIONS:
        buf, on = [], False
        for ln in lines:
            if not on:
                if start.search(ln):
                    on = True
                continue
            if end.search(ln):
                break
            buf.append(ln)
        out[name] = buf
    return out


def judge(text):
    """返回 (ok, 明细列表)。"""
    bad, total = [], 0
    for name, body in _blocks(text).items():
        n = 0
        for ln in body:
            s = ln.strip()
            if not s or s.startswith(">") or set(s) <= set("|-: "):
                continue
            is_row = s.startswith("|")
            is_item = bool(re.match(r"^\d+[.、]\s*\S", s))
            if not (is_row or is_item):
                continue
            cells = [c.strip() for c in s.strip("|").split("|")] if is_row else [s]
            if is_row and all(not c for c in cells):
                continue
            # 表头行（含「措施」「规则方向」「建议」等字样且无判据号）不算数据行
            if is_row and ("措施" in s or "规则方向" in s or "检测目标" in s):
                continue
            total += 1
            if VID.search(s) or AID.search(s) or SEE_OTHER.search(s):
                continue
            n += 1
            bad.append("%s：%s" % (name, s[:70]))
        if n:
            bad.append("  ↑ %s 共 %d 行缺判据号" % (name, n))
    return (len(bad) == 0), bad, total


GOOD = """# 报告
### 7.4 加固（Hardening）
| 类别 | 措施 | 依据（判据号） |
|------|------|--------------|
| 主机 | 权限收敛 | V-500 |
| 监控 | 新增规则 | 见 7.5 |
### 7.5 新增检测规则
| 检测目标 | 规则方向 | 依据 |
|---------|---------|------|
| WebShell 落地 | 目录新增可执行 | A132 |
## 八、改进建议
### 8.1 短期
1. 收敛 RDP 暴露面 —— 依据：V-624
2. 复核 FIM 是否真开 —— 依据：A295
## 九、附录
"""

BAD = """# 报告
### 7.4 加固（Hardening）
| 类别 | 措施 | 依据（判据号） |
|------|------|--------------|
| 账号 | 建议开启 MFA、强口令策略 | |
| 日志 | 延长留存 |  |
### 7.5 新增检测规则
| 检测目标 | 规则方向 | 依据 |
|---------|---------|------|
| C2 外联 | 域名黑名单 | |
## 八、改进建议
1. 建议加强安全意识培训
## 九、附录
"""


def selftest():
    ok1, b1, t1 = judge(GOOD)
    ok2, b2, t2 = judge(BAD)
    print("好样本：%s（%d 行）" % ("PASS" if ok1 else "FAIL", t1))
    print("坏样本：%s（%d 行，命中 %d 条）" % ("PASS" if ok2 else "FAIL", t2, len([x for x in b2 if not x.startswith("  ↑")])))
    good = ok1 and not ok2
    print("⇒ 自证：%s" % ("全部通过 ✅" if good else "未通过 ❌"))
    return 0 if good else 1


def main(argv):
    if "--selftest" in argv:
        return selftest()
    args = [a for a in argv[1:] if not a.startswith("-")]
    if not args:
        print("用法：python scripts/advice_evidence_check.py 报告.md")
        return 2
    p = args[0]
    try:
        text = io.open(p, encoding="utf-8", errors="replace").read()
    except OSError as e:
        print("[ERR] 读不到报告：%s" % e)
        return 2
    ok, bad, total = judge(text)
    print("=" * 70)
    print("加固建议依据检查 · %s（%d 行建议）" % (p, total))
    print("=" * 70)
    if ok:
        print("⇒ 全部建议都挂了本包实测判据号 ✅")
        return 0
    print("⇒ **有 %d 处建议没有判据号**，不得交付：" % len([x for x in bad if not x.startswith("  ↑")]))
    for b in bad:
        print("  " + b)
    print()
    print("说明：本包能力全部来自真机实测，给不出判据号说明该建议超出覆盖范围，")
    print("      应删除或改为「未覆盖，建议客户按其基线处理」，不得当作本包结论。")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
