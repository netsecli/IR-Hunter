#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[B+] ISF 修补器 v2：把「DW_AT_export_symbols=1 的匿名 struct/union」成员
递归提升到父类型（DWARF flatten 规则），并处理对具名类型的引用。

根因（2026-09-14 定位，v2 深化）：
  GCC 对 C11 匿名 struct/union 生成嵌套 DIE + DW_AT_export_symbols=1，
  语义为「该结构的成员视为父结构体的成员」（DWARF 规范 flatten 规则）。
  dwarf2json 0.9 未实现 ⇒ 只产出 unnamed_field_N 占位，真实字段全部丢失。

  受影响类型（实测 7.0 ISF）：
    mm_struct   2 -> 73 字段   （mm_mt / map_count / start_stack / pgd ...）
    maple_node  1 -> 11 字段   （parent / slot[31] / pad / rcu / ...）★关键
    maple_tree  3 -> 4  字段   （ma_lock 补回）
    inode       55 -> 62 字段
    file        19 -> 24 字段
    … 共 951 个类型含匿名成员

v2 相对 v1 的改进：
  1. 递归展开链式匿名嵌套（union -> 匿名 struct -> 字段），深度上限提到 24
  2. 支持 fields 值直接内联（"fields" in ref）与具名引用（ref["name"] in utypes）
  3. ★ union 语义：union 内所有匿名成员都必须展开合并（偏移同为 0，禁止
     offset 相加），否则 vol 的 has_member() 找不到 slot/parent
  4. ★ struct 语义：匿名成员展开时 offset 需叠加父偏移
  5. 展开后输出「字段名 -> offset」对照，便于人工核对

用法:
    python patch_isf_anon.py <isf.json> [--apply] [--types a,b,c]
    无 --apply 时仅报告（dry-run）
"""
# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import json
import sys
import shutil
import copy

MAX_DEPTH = 24


def is_anon_member(name, val):
    """判定是否匿名嵌入（需 flatten）。"""
    if not isinstance(name, str) or not name.startswith("unnamed_field"):
        return False
    if not isinstance(val, dict):
        return False
    return bool(val.get("anonymous", True))


def resolve_type(ref, utypes, depth):
    """把字段的 type 引用解析为 tdef dict（可能内联或具名）。"""
    if not isinstance(ref, dict):
        return None
    if "fields" in ref:
        return ref
    nm = ref.get("name")
    if nm and nm in utypes and isinstance(utypes[nm], dict):
        return utypes[nm]
    return None


def flatten_fields(tdef, utypes, depth, log, path=""):
    """递归展开 tdef.fields 中的匿名成员，返回新的 fields dict。"""
    if depth > MAX_DEPTH or not isinstance(tdef, dict):
        return None
    fields = tdef.get("fields")
    if not isinstance(fields, dict):
        return None
    kind = tdef.get("kind", "struct")
    is_union = (kind == "union")

    out = {}
    for fname, fval in fields.items():
        if not is_anon_member(fname, fval):
            out[fname] = fval
            continue

        inner_tdef = resolve_type(fval.get("type", {}), utypes, depth + 1)
        if inner_tdef is None:
            if log is not None:
                log.append("  %s%s: ⚠ 无法解析引用 %s" %
                           (path, fname, str(fval.get("type"))[:70]))
            out[fname] = fval
            continue

        inner_fields = flatten_fields(inner_tdef, utypes, depth + 1, log,
                                      path + fname + ".")
        if not isinstance(inner_fields, dict) or not inner_fields:
            out[fname] = fval
            continue

        base = fval.get("offset", 0) or 0
        # union 语义：所有成员偏移重叠，禁止叠加
        add_base = 0 if is_union else base
        n_added = 0
        for k, v in inner_fields.items():
            nk = k
            if nk in out:
                nk = "%s__%s" % (fname, k)
                if nk in out:
                    nk = "%s__%s__%d" % (fname, k, n_added)
            vv = copy.deepcopy(v)
            if isinstance(vv, dict) and "offset" in vv and add_base:
                try:
                    vv["offset"] = vv["offset"] + add_base
                except TypeError:
                    pass
            out[nk] = vv
            n_added += 1
        if log is not None:
            log.append("  %s%s (%s): 展开 %d 字段 %s" %
                       (path, fname, kind, n_added,
                        "(union, offset 不叠加)" if is_union else "(base=+%s)" % base))

    tdef["fields"] = out
    return out


TARGETS = ("mm_struct", "maple_node", "maple_tree", "maple_range_64",
           "maple_arange_64", "maple_big_node", "xa_node", "inode", "file",
           "task_struct", "vm_area_struct", "mm_slot", "anon_vma", "vma_lock")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    path = sys.argv[1]
    apply = "--apply" in sys.argv
    only = None
    for a in sys.argv:
        if a.startswith("--types="):
            only = set(a.split("=", 1)[1].split(","))

    d = json.load(open(path, encoding="utf-8"))
    ut = d["user_types"]

    # 统计
    anon_types = []
    for tname, tdef in ut.items():
        if not isinstance(tdef, dict):
            continue
        f = tdef.get("fields")
        if not isinstance(f, dict):
            continue
        if any(is_anon_member(k, v) for k, v in f.items()):
            anon_types.append(tname)

    print("=== 现状 ===")
    print("含匿名成员的类型: %d 个" % len(anon_types))

    print()
    print("=== 重点类型展开明细 ===")
    for t in TARGETS:
        if t not in ut:
            continue
        if only and t not in only:
            continue
        before = ut[t].get("fields", {})
        bnames = list(before.keys()) if isinstance(before, dict) else []
        log = []
        flatten_fields(ut[t], ut, 0, log)
        after = ut[t].get("fields", {})
        print("  %-16s %2d -> %2d 字段   before=%s" %
              (t, len(bnames), len(after), bnames[:6]))
        for l in log[:6]:
            print(l)

    if only:
        for t in only:
            if t in ut and t not in TARGETS:
                before = len(ut[t].get("fields", {}) or {})
                flatten_fields(ut[t], ut, 0, None)
                after = len(ut[t].get("fields", {}) or {})
                print("  %-16s %2d -> %2d 字段" % (t, before, after))
    else:
        # 全量展开（除目标类型外）
        print()
        print("=== 全量展开其余类型 ===")
        n = 0
        for tname in anon_types:
            if tname in TARGETS:
                continue
            f = ut[tname].get("fields")
            if isinstance(f, dict) and any(is_anon_member(k, v) for k, v in f.items()):
                flatten_fields(ut[tname], ut, 0, None)
                n += 1
        print("  展开 %d 个类型" % n)

    # 复查
    print()
    print("=== 复查（展开后仍含匿名成员的类型）===")
    left = []
    for tname, tdef in ut.items():
        f = tdef.get("fields") if isinstance(tdef, dict) else None
        if isinstance(f, dict) and any(is_anon_member(k, v) for k, v in f.items()):
            left.append(tname)
    print("  剩余 %d 个" % len(left))
    for t in left[:20]:
        f = ut[t].get("fields", {})
        print("    %-28s %s" % (t, [k for k in f if k.startswith("unnamed_field")]))
    if len(left) > 20:
        print("    ... 还有 %d 个" % (len(left) - 20))

    if apply:
        bak = path + ".orig"
        import os
        if not os.path.exists(bak):
            shutil.copy(path, bak)
            print("\n已备份原文件 → %s" % bak)
        json.dump(d, open(path, "w", encoding="utf-8"), ensure_ascii=False)
        import os as _os
        print("✅ 已写出修补后的 ISF: %s (%d B)" % (path, _os.path.getsize(path)))
    else:
        print("\n（dry-run；加 --apply 写回）")


if __name__ == "__main__":
    main()
