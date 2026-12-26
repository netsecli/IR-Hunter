#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""11-kcore-vs-lime.py —— LiME 段与 /proc/kcore 暴露范围对照（采集范围归因，来源 V-75 / A-1 定因）。

用途：回答「镜像里缺的区域，是 kcore 没暴露，还是 avml 的零消除跳过」。
用法（目标机上，root）：
    python3 11-kcore-vs-lime.py <镜像.lime>

输出：
  · kcore 的 PT_LOAD RAM 段清单与总量
  · LiME 各段是否 100% 落在 kcore 暴露范围内（是 ⇒ 缺失不是「kcore 没暴露」）
  · 段起始的 16 MiB 对齐率（★★ avml 零消除的判别特征：copy_if_nonzero 按
    MAX_BLOCK_SIZE = 0x1000 * 0x1000 = 16 MiB 块粒度跳过全零块）
  · 结论提示：对齐率高 + 全部落界内 ⇒ 缺失 = 零消除（设计行为，非采集失败）
"""
# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import struct, sys

def kcore_map(path="/proc/kcore"):
    f = open(path, "rb")
    eh = f.read(64)
    (_, _, _, _, e_phoff, _, _, _, e_phentsize, e_phnum) = struct.unpack_from("<HHIQQQIHHH", eh, 16)
    f.seek(e_phoff)
    segs = []
    for _ in range(e_phnum):
        ph = f.read(e_phentsize)
        if len(ph) < 56:
            break
        t, fl, off, va, pa, fsz, msz, al = struct.unpack_from("<IIQQQQQQ", ph)
        if t == 1 and pa != 0xFFFFFFFFFFFFFFFF and msz > 0:
            segs.append((pa, msz))
    f.close()
    return segs

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    segs = kcore_map()
    tot = sum(msz for _, msz in segs)
    print("kcore PT_LOAD RAM 段: %d 个, 共 %.3f GiB" % (len(segs), tot / 1024 ** 3))
    outside = 0; aligned = 0; n = 0; total_lime = 0
    with open(sys.argv[1], "rb") as f:
        while True:
            hdr = f.read(32)
            if len(hdr) < 32:
                break
            magic, ver, saddr, eaddr, _r = struct.unpack("<IIQQQ", hdr)
            if magic != 0x4C694D45:
                print("[FAIL] 魔数异常"); return 3
            ln = eaddr - saddr + 1
            n += 1; total_lime += ln
            if not any(pa <= saddr and saddr + ln - 1 <= pa + msz - 1 for pa, msz in segs):
                outside += 1
            if saddr % (16 * 1024 * 1024) == 0:
                aligned += 1
            f.seek(ln, 1)
    print("LiME 段: %d, 数据 %.3f GiB" % (n, total_lime / 1024 ** 3))
    print("落界内   : %d / %d%s" % (n - outside, n, "  ✓（缺失不是 kcore 没暴露）" if outside == 0 else "  [!!] 有段越界"))
    print("16MiB 对齐: %d / %d (%.0f%%)%s" % (aligned, n, aligned / n * 100 if n else 0,
          "  ✓ 零消除特征（设计行为）" if aligned / max(n, 1) > 0.9 else ""))
    print("结论: 若落界 100% 且高对齐 ⇒ 低覆盖率 = avml 16MiB 块级零消除（非零率），非采集失败（V-75 判据 8）")
    return 0

if __name__ == "__main__":
    sys.exit(main())
