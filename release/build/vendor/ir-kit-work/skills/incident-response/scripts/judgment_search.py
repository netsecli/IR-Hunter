#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
judgment_search.py — 在「判据总索引」里按关键词检索（离线 · 纯标准库 · 解压即用）

为什么需要这个脚本
------------------
SKILL.md 是入口，但入口只引用了极少数编号；真正的判据在
`references/judgment-index.md`（**2303 条**），人工扫不动。
原先的文档写「跑 `_toolkit-work/test_gate.py search "<关键词>"`」，但那条路是断的：
  ① `_toolkit-work/` **不在发布包内**，用户拿不到
  ② 那个脚本**根本没有 `search` 子命令**（只有 index / check / commit）
于是「按关键词找判据」这件事实际上做不到。本脚本补上这条路。

用法
----
    python scripts/judgment_search.py "auditd 停了"
    python scripts/judgment_search.py "webshell 落地" --limit 5
    python scripts/judgment_search.py "journal 限速" --topic 取证
    python scripts/judgment_search.py "su 提权" --json
    python scripts/judgment_search.py --topics          # 只列主题目录
    python scripts/judgment_search.py "V-933"           # 按编号直取

退出码
------
    0  有命中
    1  无命中（会打印「未命中」+ 建议，不返回空列表了事）
    2  索引文件缺失

★ 设计原则：**不返回「没找到」就完事**。零命中时必须告诉使用者下一步怎么走
  （换短词 / 按主题浏览 / 按编号直取），否则用户会把「检索不到」误当成「没做过」。
"""
import io
import os
import re
import sys
import json
import math

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
INDEX = os.path.join(SKILL, "references", "judgment-index.md")
SYMPTOM = os.path.join(SKILL, "references", "symptom-index.tsv")

ROW = re.compile(r"^\|\s*\*\*(V-\d+|A\d+)\*\*\s*\|(.*)$")
TOPIC = re.compile(r"^##\s+(.+?)\s*$")
EN = re.compile(r"[A-Za-z0-9_\.\-/]{2,}")
CJK = re.compile(r"[\u4e00-\u9fff]{2,}")

# 功能词：几乎不携带检索价值，留着会把「判断」「怎么」这类词当成命中依据
STOP = set("""怎么 如何 什么 哪些 是否 能不能 是不是 为什么 请问 一下 帮我 帮我查 可以 需要 应该
有没有 怎样 这个 那个 的话 时候 情况 问题 相关 东西 就是 还是 以及 并且 但是 因为 所以
查看 查询 确认 检查 看看 告诉 介绍 说明 一般 通常""".split())


def load(path):
    """解析索引 -> [(id, text, env, doc, topic)] + 主题计数"""
    rows, topics = [], []
    cur = "未分类"
    with io.open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            m = TOPIC.match(line)
            if m and not line.startswith("###"):
                cur = m.group(1).strip()
                if cur not in ("主题目录",):
                    topics.append(cur)
                continue
            m = ROW.match(line)
            if not m:
                continue
            vid, rest = m.group(1), m.group(2)
            # rest 形如:  结论 | 环境 | `文档` |   —— 行尾还有分隔符，split 后是空串
            # 结论里可能含 `|`（引用表格时），所以从**尾部**取环境与文档最稳
            parts = [p.strip() for p in rest.split("|")]
            while parts and parts[-1] == "":
                parts.pop()
            if len(parts) < 3:
                continue
            text = parts[0]
            doc = parts[-1].strip("`").strip()
            env = parts[-2].strip("`").strip()
            rows.append((vid, text, env, doc, cur))
    return rows, topics


def tokenize(s):
    """英文按词；中文取 2-gram（中文没有空格，整段匹配率太低）。
    功能词丢弃：`怎么判断` 里的「怎么」不该成为命中理由。"""
    out = []
    for m in EN.finditer(s):
        t = m.group(0).lower()
        if len(t) >= 2:
            out.append(t)
    for m in CJK.finditer(s):
        seg = m.group(0)
        if len(seg) <= 4 and seg not in STOP:
            out.append(seg)
        for i in range(len(seg) - 1):
            bg = seg[i:i + 2]
            if bg in STOP:
                continue
            out.append(bg)
    return [t for t in out if t not in STOP]


def build_idf(rows):
    df = {}
    for _, text, env, doc, _ in rows:
        for t in set(tokenize(text + " " + env + " " + doc)):
            df[t] = df.get(t, 0) + 1
    n = max(len(rows), 1)
    return {t: math.log((n + 1.0) / (c + 0.5)) for t, c in df.items()}


def weight(t):
    """技术检索里「命令名 / 事件 ID / 组件名」是硬信号；中文 2-gram 噪声大，降权。
    实测：「auditd 停了怎么判断」原本被命中「判断」的无关条目压过 —— 靠的就是这层权重。"""
    if re.match(r"^[a-z0-9]", t):
        return 1.7
    if len(t) >= 4:
        return 1.25
    if len(t) == 3:
        return 1.0
    return 0.55  # 2-gram


def score(q_tokens, text, env, doc, idf):
    body = (text + " " + env + " " + doc).lower()
    hits, s = [], 0.0
    for t in set(q_tokens):
        if t in body:
            s += idf.get(t, 1.0) * weight(t)
            hits.append(t)
    # 长词优先：完整英文词/整段中文命中额外加分，避免被 2-gram 噪声主导
    for t in set(q_tokens):
        if len(t) >= 4 and t in body:
            s += 1.5
    return s, hits


def load_symptoms():
    """现象词典：现场说法 -> 一组该看的判据。
    存在的理由：用户往往只知道「变卡了」「日志没了」，不知道该搜什么技术词。
    这类查询靠关键词检索几乎必然失准（实测「磁盘满了」会命中 AD CS 证书日志）。"""
    rows = []
    if not os.path.exists(SYMPTOM):
        return rows
    for line in io.open(SYMPTOM, encoding="utf-8"):
        line = line.strip("\n").lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        p = line.split("\t")
        if len(p) < 5:
            continue
        rows.append({
            "id": p[0].strip(),
            "aliases": [a.strip() for a in p[1].split("|") if a.strip()],
            "judgments": [j.strip() for j in p[2].split(",") if j.strip()],
            "extra": p[3].strip(),
            "note": p[4].strip(),
        })
    return rows


def norm_cn(s):
    """去掉语气/时态虚词再匹配。
    用户不会跟词典一字不差：说「日志没了好几天」而词典写「日志没有」——
    不归一化就永远匹配不上。实测这句话原本落空。
    ★ 只去**单字虚词**：「好几」「一直」不是虚词，去掉会把上下文吃断
      （实测把「日志没了好几天」变成「日志没天」，反而更匹配不上）。"""
    for ch in "了的呢啊呀吗吧嘛哦着过":
        s = s.replace(ch, "")
    return s


def match_symptom(q, syms):
    """取**最长**的别名匹配：避免「进程」把「可疑进程」压掉。

    ★ 支持 `A*B` 语法：表示 A、B **都出现即可，不必连续**（顺序无关）。
      起因是 E2E 实测：运维说「多了个**叫 svcmon 的**账号」，而词典写「多了个账号」——
      连续匹配永远对不上。真实说法会在中间插成分，这是坐在机房想不出来的。
    """
    ql = norm_cn(q.lower())
    best, best_len = None, 0
    for s in syms:
        for a in s["aliases"]:
            al = norm_cn(a.lower())
            if "*" in al:
                parts = [p for p in al.split("*") if p]
                if len(parts) < 2:
                    continue
                if all(p in ql for p in parts):
                    score_len = sum(len(p) for p in parts) + len(parts) - 1
                    if score_len > best_len:
                        best, best_len = (s, a), score_len
                continue
            if len(al) >= 2 and al in ql and len(al) > best_len:
                best, best_len = (s, a), len(al)
    return best


def show_symptom(hit, by_id):
    s, alias = hit
    print("★ 现象匹配：「%s」→ %s" % (alias, s["id"]))
    print()
    for j in s["judgments"]:
        r = by_id.get(j)
        if not r:
            print("   %-7s (索引里暂无)" % j)
            continue
        body = r[1] if len(r[1]) <= 130 else r[1][:130] + "…"
        print("   %-7s %s" % (j, body))
    print()
    if s["note"] and s["note"] != "—":
        print("   ★ 边界：%s" % s["note"])
    if s["extra"]:
        print("   补充检索词：%s" % s["extra"])
    print()


def main():
    args = sys.argv[1:]
    if not os.path.exists(INDEX):
        sys.stderr.write("[ERR] 找不到索引文件：%s\n" % INDEX)
        return 2
    rows, topics = load(INDEX)
    syms = load_symptoms()
    by_id = {r[0]: r for r in rows}

    if not args or args[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0

    if "--selftest" in args:
        # 坏样本自证（2026-11-11 补）：检索器坏掉时只会「什么都不命中」，
        # 使用者会把「查不到」当成「没做过」—— 这正是本包最贵的误判。
        idf0 = build_idf(rows)
        def _cnt(q):
            qt0 = tokenize(q)
            return sum(1 for (_v, t, e, d, _tp) in rows if score(qt0, t, e, d, idf0)[0] > 0)
        cases = [(u"半同步", True), (u"MGR", True), (u"auditd", True),
                 # ★ 反例必须用「分词后仍是整词且正文里没有」的串：中文 2-gram 会命中「不/的/词」
                 #   这类虚词（实测 47 条假命中），那是设计使然，不是检索器坏了。
                 (u"qqzzxx9977", False)]
        bad = 0
        print("judgment_search --selftest（索引 %d 条 / %d 主题）" % (len(rows), len(topics)))
        for q, want in cases:
            n = _cnt(q)
            ok = (n > 0) == want
            bad += (not ok)
            print("  %-26s 命中 %-5d 期望 %-3s ⇒ %s"
                  % (q, n, ">0" if want else "0", "PASS" if ok else "**FAIL**"))
        ok = len(rows) >= 500
        bad += (not ok)
        print("  %-26s %-11d 期望 ≥500 ⇒ %s" % (u"索引条目数", len(rows), "PASS" if ok else "**FAIL**"))
        print("合计 %d 例，失守 %d" % (len(cases) + 1, bad))
        return 0 if bad == 0 else 1

    if "--symptoms" in args:
        print("现象词典（%d 个现象）：说明只用现象词时该看哪几条判据" % len(syms))
        for s in syms:
            print("  %-5s %s" % (s["id"], " / ".join(s["aliases"][:6])))
        print("\n用法：python scripts/judgment_search.py \"变卡了\" --symptom")
        return 0

    if "--topics" in args:
        # ★ v2.10.88：只给「主题 + 条数 + 怎么取」，**不给「主文档」列**。
        #   实测：17 个主题里有 2 个（MQ 130 条 / 内存与进程 56 条）**没有专属现场手册**，
        #   内容只在判据正文里；硬填一个文档名会把模型引去读错文件。
        #   ⇒ 主题只用于「缩小范围」，取内容一律走关键词 + --topic 过滤。
        print("主题目录（共 %d 条判据 / %d 个主题）" % (len(rows), len(topics)))
        cnt = {}
        for r in rows:
            cnt[r[4]] = cnt.get(r[4], 0) + 1
        print("  %-32s %5s" % ("主题", "条数"))
        for t in topics:
            if t in cnt:
                print("  %-32s %5d" % (t, cnt[t]))
        print()
        print("取某一块的内容（不要整读索引）：")
        print("  python scripts/judgment_search.py \"<关键词>\" --topic \"<上面的主题名>\"")
        print("接报原话优先：python scripts/case_route.py --symptom \"<原话>\"")
        return 0

    limit = 8
    topic_kw = None
    env_kw = None
    as_json = "--json" in args
    q = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--limit" and i + 1 < len(args):
            try:
                limit = max(1, int(args[i + 1]))
            except ValueError:
                pass
            i += 2
            continue
        if a == "--topic" and i + 1 < len(args):
            topic_kw = args[i + 1]
            i += 2
            continue
        if a == "--env" and i + 1 < len(args):
            env_kw = args[i + 1]
            i += 2
            continue
        if not a.startswith("--"):
            q.append(a)
        i += 1

    query = " ".join(q).strip()
    if not query:
        sys.stderr.write("[ERR] 没给关键词。例：python scripts/judgment_search.py \"auditd 停了\"\n")
        return 2

    # 现象优先：用户只描述现象时，关键词检索基本不靠谱，先给「该看哪几条」
    sym_hit = match_symptom(query, syms)
    if "--symptom" in args:
        if sym_hit:
            show_symptom(sym_hit, by_id)
            return 0
        print("[未命中现象词典] 「%s」不在 %d 个现象里。" % (query, len(syms)))
        print("  看全部现象：--symptoms ；或去掉 --symptom 用普通关键词搜索。")
        return 1

    # 按编号直取（`--similar` 时让路：那要看的是「相邻条目」而不是这一条本身）
    m = re.match(r"^(V-\d+|A\d+)$", query, re.I)
    if m and "--similar" not in args:
        hit = [r for r in rows if r[0].upper() == m.group(1).upper()]
        if hit:
            for vid, text, env, doc, tp in hit:
                print("%s  [%s]" % (vid, tp))
                print("  结论: %s" % text)
                print("  环境: %s" % (env or "未记录"))
                print("  出处: %s" % doc)
            return 0
        print("[未命中] 索引里没有 %s —— 可能是新增判据未重建索引，或编号写错。" % query)
        return 1

    # --similar <编号>：找到一条后看「相邻的还有哪些」——索引是平铺的，没有子问题分组
    if "--similar" in args:
        i = args.index("--similar")
        vid = args[i + 1] if i + 1 < len(args) else ""
        target = by_id.get(vid)
        if not target:
            print("[ERR] 索引里没有 %s。先普通检索定位编号，或 --topics 浏览。" % vid)
            return 2
        idf2 = build_idf(rows)
        qt2 = tokenize(target[1] + " " + target[3])
        near = []
        for r in rows:
            if r[0] == vid:
                continue
            s2, _ = score(qt2, r[1], r[2], r[3], idf2)
            if s2 <= 0:
                continue
            if r[4] == target[4]:
                s2 *= 1.5  # 同主题优先
            near.append((s2, r))
        near.sort(key=lambda x: -x[0])
        print("相似于 %s [%s]" % (vid, target[4]))
        print("  %s" % target[1][:110])
        print()
        if not near:
            print("[无相似条目] 这条判据在索引里很孤立——通常意味着它是某个方向的第一条，")
            print("  后续同方向的判据还没沉淀，或措辞与其他条目差异过大。")
            return 1
        for n, (s2, r) in enumerate(near[:limit], 1):
            print("%d. [%s] %s" % (n, r[0], r[1][:110]))
            print("   主题: %s | 出处: %s" % (r[4], r[3]))
            print()
        return 0

    idf = build_idf(rows)
    qt = tokenize(query)
    scored = []
    for vid, text, env, doc, tp in rows:
        if topic_kw and topic_kw not in tp:
            continue
        # --env：按「实测环境」筛选。★ 环境列只填了 26%，空的不等于「不适用」
        # —— 所以命中为空时要说清这一点，不能让人误以为「我的环境没做过」
        if env_kw and env_kw.lower() not in (env or "").lower():
            continue
        s, hits = score(qt, text, env, doc, idf)
        if s > 0:
            scored.append((s, vid, text, env, doc, tp, hits))
    scored.sort(key=lambda x: -x[0])
    top = scored[:limit]

    if not top:
        print("[未命中] 「%s」在 %d 条判据里没有命中。" % (query, len(rows)))
        print()
        print("★ 这不等于「包里没做过这件事」，只等于「这个说法没匹配上」。下一步：")
        print("  1) 换更短的词 —— 中文取 2~4 字，英文用命令名/事件 ID（如 `auditd` / `4698` / `weblogic`）")
        print("  2) 按主题浏览：python scripts/judgment_search.py --topics")
        print("  3) 若确定做过但搜不到，说明该判据的措辞与现场用语不一致，应补进索引关键词")
        return 1

    if as_json:
        print(json.dumps([{"id": v, "topic": tp, "text": t, "env": e, "doc": d, "score": round(s, 2)}
                          for s, v, t, e, d, tp, _ in top], ensure_ascii=False, indent=2))
        return 0

    # 现象 + 关键词：先给现象直答，再给关键词命中（两者互补，不互相取代）
    if sym_hit:
        show_symptom(sym_hit, by_id)
        print("以下为关键词命中（补充）：")
        print()

    print("命中 %d / %d 条（按相关度）" % (len(top), len(scored)))
    print()
    for n, (s, vid, text, env, doc, tp, hits) in enumerate(top, 1):
        body = text if len(text) <= 150 else text[:150] + "…"
        print("%d. [%s] %s" % (n, vid, body))
        print("   主题: %s | 环境: %s | 出处: %s" % (tp, env or "未记录", doc))
        print("   命中: %s" % ", ".join(sorted(set(hits))[:8]))
        print()
    print("下一步：`python scripts/judgment_search.py %s` 可按编号直取全文位置" % top[0][1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
