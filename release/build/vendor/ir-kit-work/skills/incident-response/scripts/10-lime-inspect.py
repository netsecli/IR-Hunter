#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""10-lime-inspect.py —— LiME 镜像一次遍历体检：魔数/段数/数据量/sha256/地址分布（来源 V-75）。

用法：
    python 10-lime-inspect.py <镜像.lime> [--sha] [--sysram-gib 15.999]

输出：
  · 魔数与版本（LiME 1.x = 'EMiL'；★★ AVML --compress 产物 = 'AVML' v2（AvmlCompressed），
    不是 LiME ⇒ vol3 不能直读，须先 `avml convert` 转回 —— 见 V-75 同期实测）
  · 段数 / 数据字节量 / 可选 sha256（与分段读取共用一次遍历）
  · 按起始地址 GiB 分桶的分布（定位缺失集中区，如 V-75 的「低端 4 GiB 仅 9.4%」）
  · 给 --sysram-gib 时输出覆盖率；★ 覆盖率实为「非零率」——AVML 默认 16 MiB 块级零消除
    （源码 image.rs: copy_if_nonzero 对全零块连 header 都不写），随负载波动是设计行为。
"""
# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import struct, sys, hashlib

MAGIC_LIME = 0x4C694D45  # 'EMiL' (LE)

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    path = sys.argv[1]
    do_sha = "--sha" in sys.argv
    sysram = None
    if "--sysram-gib" in sys.argv:
        sysram = float(sys.argv[sys.argv.index("--sysram-gib") + 1])
    h = hashlib.sha256()
    segs = 0; total = 0; buckets = {}
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(0)
        if head[:4] == b"AVML":
            print("[!!] 该文件是 AVML v2（AvmlCompressed）压缩格式，不是 LiME 镜像")
            print("     vol3 无法直读 ⇒ 先转换: avml convert <文件> [输出.lime]")
            return 3
        while True:
            hdr = f.read(32)
            if len(hdr) < 32:
                break
            magic, ver, saddr, eaddr, _res = struct.unpack("<IIQQQ", hdr)
            if magic != MAGIC_LIME:
                print("[FAIL] 段 %d 魔数异常 @offset（非 LiME 或已损坏）" % segs); return 3
            ln = eaddr - saddr + 1
            remaining = ln; seg_hash = None
            if do_sha:
                pass
            while remaining > 0:
                chunk = f.read(min(1 << 22, remaining))
                if not chunk:
                    print("[FAIL] 文件在段 %d 数据区截断" % segs); return 3
                if do_sha:
                    h.update(chunk)
                remaining -= len(chunk)
            segs += 1; total += ln
            buckets[saddr >> 30] = buckets.get(saddr >> 30, 0) + ln
    print("魔数      : EMiL (LiME) ✓  版本字段=%d" % ver)
    print("段数      : %d" % segs)
    print("数据量    : %d B = %.3f GiB" % (total, total / 1024 ** 3))
    if do_sha:
        print("sha256    : %s" % h.hexdigest())
    print("地址分布（按起始 GiB 分桶）:")
    for b in sorted(buckets):
        print("  >= %2d GiB : %10.1f MiB" % (b, buckets[b] / 1024 ** 2))
    if sysram:
        print("覆盖率(对 %.3f GiB) : %.1f%%  ★ 实为非零率（16 MiB 块级零消除）" % (sysram, total / (sysram * 1024 ** 3) * 100))
    return 0

if __name__ == "__main__":
    sys.exit(main())
