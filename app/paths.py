#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
paths.py — 运行期路径解析（开发态与打包态统一）

为什么单独做一层
----------------
本项目所有资源定位都依赖 `__init__.py` 同级目录。**PyInstaller onefile 下 `__file__`
指向临时解包目录 `sys._MEIPASS`，且进程退出即删**。若直接把 `os.path.dirname(__file__)`
当安装根，打包后会出现「能找到代码、找不到 knowledge/scripts」——即风险 R4。

统一规则：
  开发态  root = 本文件所在目录
  打包态  root = sys._MEIPASS（资源随包解包于此）
  知识/脚本一律位于 <root>/ir-kit-work

★ 判定只认 `sys.frozen` 与 `sys._MEIPASS` 两个信号，不猜环境。
"""
from __future__ import annotations

import json
import os
import sys

PKG_DIRNAME = "ir-kit-work"
POINTER_NAME = "pkg_pointer.json"


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False)) and bool(getattr(sys, "_MEIPASS", None))


def app_root() -> str:
    """应用根：打包态为 _MEIPASS，开发态为本文件目录。"""
    if is_frozen():
        return os.path.abspath(sys._MEIPASS)          # noqa: SLF001
    return os.path.dirname(os.path.abspath(__file__))


def _pointer_pkg() -> str:
    """开发态专家包指针：环境变量 > 产品根 pkg_pointer.json > 空。

    ★ 2026-12-07 独立成产品目录后，产品与专家包**不再是父子关系**，
      原来的「向上逐级找」必然落空。指针是唯一真源：改路径只改 pkg_pointer.json，
      专家包本身仍留在原项目里做唯一权威源（不复制第二份知识库）。
    """
    env = os.environ.get("IR_PKG_ROOT")
    if env and os.path.isdir(env):
        return os.path.abspath(env)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # 产品根
    try:
        with open(os.path.join(root, POINTER_NAME), "r", encoding="utf-8") as f:
            js = json.load(f)
        cand = (js.get("path") or "").strip()
        if cand:
            cand = os.path.normpath(os.path.join(root, cand))
            if os.path.isdir(cand):
                return cand
    except (OSError, ValueError):
        pass
    return ""


def pkg_root() -> str:
    """专家包根（知识 + 脚本 + agent 定义）。

    打包态：<MEIPASS>/ir-kit-work（随包数据，唯一位置）
    开发态：环境变量 IR_PKG_ROOT > 产品根 pkg_pointer.json > 向上逐级找 ir-kit-work
    """
    primary = os.path.join(app_root(), PKG_DIRNAME)
    if is_frozen():
        return primary
    ptr = _pointer_pkg()
    if ptr:
        return ptr
    cur = os.path.dirname(os.path.abspath(__file__))
    for _ in range(4):
        cand = os.path.join(cur, PKG_DIRNAME)
        if os.path.isdir(cand):
            return cand
        cur = os.path.dirname(cur)
    return primary


def case_root_default() -> str:
    """默认案件目录。

    ★ 不能再用 exe 旁边的 cases/：发布包里那个目录放的是**答案键**（只读参考），
      双击打开后看板只会列出答案键案例、读不到 run.json，界面一片「—」，
      用户会判定产品坏了（2026-12-07 实机就是这个现象）。
      打包态改用用户数据目录：可写、升级不丢、与安装目录解耦。
    """
    if is_frozen():
        base = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"),
                            "IR-Hunter", "cases")
    else:
        base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases")
    return base


def describe() -> dict:
    return {"frozen": is_frozen(), "app_root": app_root(), "pkg_root": pkg_root(),
            "pkg_exists": os.path.isdir(pkg_root()),
            "case_root": case_root_default()}


def selftest() -> int:
    """自证：模拟冻结态，断言资源根切到 _MEIPASS 而不是源码目录。"""
    import tempfile
    poses = []
    poses.append(("P1 开发态=本文件目录",
                  app_root() == os.path.dirname(os.path.abspath(__file__)), app_root()))

    d = tempfile.mkdtemp(prefix="irfrozen_")
    old_frozen, old_meipass = getattr(sys, "frozen", None), getattr(sys, "_MEIPASS", None)
    try:
        sys.frozen = True
        sys._MEIPASS = d
        poses.append(("P2 冻结态=MEIPASS", app_root() == os.path.abspath(d), app_root()))
        poses.append(("P3 冻结态包根=MEIPASS/ir-kit-work",
                      pkg_root() == os.path.join(os.path.abspath(d), PKG_DIRNAME), pkg_root()))
        poses.append(("P4 冻结态不回落源码目录",
                      pkg_root() != os.path.join(
                          os.path.dirname(os.path.abspath(__file__)), PKG_DIRNAME),
                      "已切走"))
    finally:
        if old_frozen is None:
            try:
                del sys.frozen
            except AttributeError:
                pass
        else:
            sys.frozen = old_frozen
        if old_meipass is None:
            try:
                del sys._MEIPASS
            except AttributeError:
                pass
        else:
            sys._MEIPASS = old_meipass

    poses.append(("P5 还原后回开发态", app_root() == os.path.dirname(os.path.abspath(__file__)),
                  app_root()))
    poses.append(("P6 开发态能找到真实包", os.path.isdir(pkg_root()), pkg_root()))
    ptr = _pointer_pkg()
    poses.append(("P7 指针生效", (not ptr) or pkg_root() == ptr,
                  ptr or "(无指针，回落向上查找)"))

    print("=" * 60)
    print("路径解析 · 自证（含冻结态模拟）")
    print("=" * 60)
    for n, ok, note in poses:
        print("  [%s] %-26s %s" % ("PASS" if ok else "FAIL", n, note[:60]))
    bad = [p[0] for p in poses if not p[1]]
    print("-" * 60)
    if bad:
        print("⇒ 失败：%s" % "、".join(bad))
        return 1
    print("⇒ 全部通过（%d/%d）" % (len(poses), len(poses)))
    return 0


if __name__ == "__main__":
    print(describe())
    sys.exit(selftest())
