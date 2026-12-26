# -*- coding: utf-8 -*-
"""claim_audit.py — 表 A「未实测」声明 vs 来源文档实际内容的交叉巡检

背景（2026-11-01 的真实事故）：
  表 A 的 A9 写着「`audit=0` 盲区 …… 至今无实测条目」，
  而它自己指向的 `kylin-kysec-and-cloudnative-forensics.md` §三里**早就有实测**（2026-09-13）。
  我读 A9 时采信了那句话、没打开被指向的正文，于是把「已实测」写成了「未测」，发进了 v2.9.124。

判据：
  ① 找出表 A 里含「未实测 / 无实测 / 至今无」的行；
  ② 取该行「来源」列里出现的 `xxx.md`；
  ③ 若该文件的正文里存在「实测」且带日期/✅ 的行 ⇒ 报告冲突（声明说没测，文档说测了）。

用法：
  python claim_audit.py                 # 扫包内 references/
  python claim_audit.py --selftest      # 自证：1 个冲突样本 + 1 个干净样本
退出码：0 = 无冲突；1 = 有冲突；2 = 参数/文件错误
"""
import argparse
import io
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))   # ir-kit-work
REF = os.path.join(ROOT, 'skills', 'incident-response', 'references')
CB = os.path.join(REF, 'capability-boundaries.md')

# ★ 只抓【绝对声明】：'至今无实测' / '无任何实测' / '全无实测' / '无实测条目'。
#    '部分未实测'（如 A9 的 permissive 两态）**不算** —— 那种条目文档里当然有别的实测，
#    一律抓会把大门禁淹掉（v1 实测：A38/A145 全是误报）。
UND = re.compile(r'至今无[^\n|]{0,12}实测|无任何实测|全无实测|无实测条目')
MEASURED = re.compile(r'(实测|✅)[^\n]{0,40}(20\d\d-\d\d-\d\d)|(20\d\d-\d\d-\d\d)[^\n]{0,40}(实测|✅)')


def read(p):
    try:
        return io.open(p, encoding='utf-8').read()
    except (OSError, UnicodeDecodeError):
        return ''


def a_rows(text):
    """返回 [(编号, 整行)]，只取表 A 的数据行"""
    out = []
    for line in text.split('\n'):
        m = re.match(r'^\|\s*(A\d+)\s*\|', line)
        if m:
            out.append((m.group(1), line))
    return out


def docs_in_row(row):
    return sorted(set(re.findall(r'`([A-Za-z0-9_./-]+\.md)`', row)))


def audit(ref_dir, cb_path, verbose=True):
    cb = read(cb_path)
    if not cb:
        return None, '读不到 %s' % cb_path
    findings = []
    checked = 0
    for num, row in a_rows(cb):
        if not UND.search(row):
            continue
        for doc in docs_in_row(row):
            p = os.path.join(ref_dir, doc)
            if not os.path.isfile(p):
                continue
            checked += 1
            body = read(p)
            hits = [l.strip() for l in body.split('\n') if MEASURED.search(l)]
            if hits:
                findings.append((num, doc, hits[:3]))
    if verbose:
        print('=' * 78)
        print('表 A「未实测」声明 × 来源文档实测 交叉巡检')
        print('=' * 78)
        print('  含「未实测/无实测/至今无」的表 A 行中，指向的真实文档数 = %d' % checked)
        if not findings:
            print('  ⇒ 无冲突：没有「宣称未测、但来源文档里有带日期实测」的条目')
        for num, doc, hits in findings:
            print('  [冲突] %s → %s' % (num, doc))
            for h in hits:
                print('        %s' % h[:120])
    return findings, None


def selftest():
    d = tempfile.mkdtemp(prefix='ca_')
    ref = os.path.join(d, 'references')
    os.makedirs(ref)
    # 坏样本：声明未实测，文档里却有带日期的实测
    io.open(os.path.join(ref, 'bad.md'), 'w', encoding='utf-8').write(
        '# 坏\n\n## 三、拦截面（实测）\n\n2026-09-13 实测：拒绝零留痕。\n')
    # 好样本：文档里没有实测日期
    io.open(os.path.join(ref, 'good.md'), 'w', encoding='utf-8').write(
        '# 好\n\n本文件只讲概念，没有做过实验。\n')
    cb = os.path.join(d, 'capability-boundaries.md')
    io.open(cb, 'w', encoding='utf-8').write(
        '| A1 | **坏条目**（至今无实测条目） | 环境 | `bad.md` |\n'
        '| A2 | **好条目**（未实测） | 环境 | `good.md` |\n'
        '| A3 | **正常条目**（已实测 2026-09-13） | 环境 | `bad.md` |\n')

    print('--- 坏样本（应有 1 条冲突：A1）---')
    f1, err = audit(ref, cb)
    ok1 = err is None and len(f1) == 1 and f1[0][0] == 'A1'
    print('   判读：%s' % ('PASS' if ok1 else 'FAIL'))

    # 修好 bad 文档后，应无冲突
    io.open(os.path.join(ref, 'bad.md'), 'w', encoding='utf-8').write('# 坏\n\n无日期，不算实测。\n')
    print('--- 好样本（应无冲突）---')
    f2, err = audit(ref, cb)
    ok2 = err is None and len(f2) == 0
    print('   判读：%s' % ('PASS' if ok2 else 'FAIL'))

    print('=' * 78)
    print('自证结果：%s' % ('PASS（1 坏抓得住 / 1 好放得过）' if (ok1 and ok2) else 'FAIL'))
    return 0 if (ok1 and ok2) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--selftest', action='store_true')
    ap.add_argument('--ref', default=REF)
    ap.add_argument('--cb', default=CB)
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    findings, err = audit(a.ref, a.cb)
    if err:
        print(err)
        return 2
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
