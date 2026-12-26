#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""12-ntfs-mft-scan.py —— NTFS $MFT 只读扫描：找被删文件记录并按 runlist 恢复（Windows，须管理员）。

来源：v1.31.24 / V-78 实测工具（删快照后 NTFS 物理恢复收口）的通用化版本。
用法（管理员 PowerShell/CMD）：
    python 12-ntfs-mft-scan.py <卷> [--ext .vmem,.vmsn,.vmdk,.vmsd] [--out <输出目录>]
示例：
    python 12-ntfs-mft-scan.py E:
    python 12-ntfs-mft-scan.py \\\\.\\D: --ext .vmem,.vmsn --out D:\\case\\recovered

行为与边界：
  · 全程【只读卷】；恢复输出写到 --out（默认 .\\mft-recovered）。
  · 先做【存活文件对照】（in_use=1 且后缀匹配）证明解析器有效，再下「0 命中」结论。
  · 判据：in_use=0 且文件名后缀匹配 ⇒ 按 $DATA runlist 逐段恢复（稀疏段写零）。
  · ★ 实测结论（V-78）：删快照约 4 小时后 $MFT 记录常已被重用/清除 ⇒ 「0 命中」
    在对照通过时是【有效结论】（常规恢复工具同样无入口）；剩余途径仅签名 carving 与 VSS。
  · 实操教训：NTFS BPB 的 $MFT 簇号在偏移 0x30；提权运行时避免中文+空格路径传参。
"""
# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import struct, sys, os, time

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    vol = sys.argv[1]
    if not vol.startswith("\\\\.\\"):
        vol = "\\\\.\\%s" % vol.rstrip(":\\")
    exts = ('.vmem', '.vmsn', '.vmdk', '.vmsd')
    outdir = os.path.join(os.getcwd(), "mft-recovered")
    a = sys.argv[2:]
    if "--ext" in a:
        i = a.index("--ext"); exts = tuple(e.strip().lower() for e in a[i + 1].split(",")); a = a[:i] + a[i + 2:]
    if "--out" in a:
        i = a.index("--out"); outdir = a[i + 1]; a = a[:i] + a[i + 2:]
    os.makedirs(outdir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    rep_path = os.path.join(outdir, "report-%s.txt" % stamp)
    rep = open(rep_path, "w", encoding="utf-8")

    def log(m):
        print(m, flush=True); rep.write(m + "\n"); rep.flush()

    log("[*] 卷=%s 后缀=%s 输出=%s" % (vol, exts, outdir))
    f = open(vol, "rb")
    log("[OK] 原始卷已打开（只读）")
    bs = f.read(512)
    if bs[3:11] != b"NTFS    ":
        log("[FAIL] 不是 NTFS 卷"); return 3
    bps = struct.unpack_from("<H", bs, 11)[0]
    spc = bs[13]
    mft_clu = struct.unpack_from("<Q", bs, 0x30)[0]     # ★ $MFT 簇号在 0x30（FAT 风格的 0x18 是错的）
    csz = bps * spc
    v = struct.unpack_from("<b", bs, 0x40)[0]
    rec_size = 1 << (-v) if v < 0 else v * bps
    log("bps=%d spc=%d cluster=%dB mft@簇%d 记录=%dB" % (bps, spc, csz, mft_clu, rec_size))

    def apply_fixup(rec):
        if rec[:4] != b"FILE":
            return None
        usa_off, usa_cnt = struct.unpack_from("<HH", rec, 4)
        rec = bytearray(rec)
        for i in range(1, usa_cnt):
            val = rec[usa_off + i * 2: usa_off + i * 2 + 2]
            end = i * 512 - 2
            rec[end:end + 2] = val
        return rec

    def attrs(rec):
        off = struct.unpack_from("<H", rec, 0x14)[0]
        used = struct.unpack_from("<H", rec, 0x18)[0]
        while off + 8 <= used <= rec_size:
            atype, alen = struct.unpack_from("<II", rec, off)
            if atype == 0xFFFFFFFF or alen == 0:
                return
            yield off, atype, alen
            off += alen

    def parse_runlist(data):
        runs, lcn, i = [], 0, 0
        while i < len(data) and data[i] != 0:
            h = data[i]; i += 1
            lb, lo = h & 0x0F, h >> 4
            if lb == 0:
                break
            length = int.from_bytes(data[i:i + lb], "little"); i += lb
            if lo & 0x8:
                runs.append((None, length))
            else:
                off = int.from_bytes(data[i:i + lo], "little", signed=True); i += lo
                lcn += off
                runs.append((lcn, length))
        return runs

    def file_name(rec2):
        nm = None
        for off, atype, alen in attrs(rec2):
            if atype == 0x30:
                cl = struct.unpack_from("<I", rec2, off + 0x10)[0]
                co = struct.unpack_from("<H", rec2, off + 0x14)[0]
                if cl and co:
                    base = off + co
                    nl = rec2[base + 0x40]
                    nm = rec2[base + 0x42: base + 0x42 + nl * 2].decode("utf-16-le", "replace")
        return nm

    # $MFT 记录 0 → $DATA → 大小与 runlist
    f.seek(mft_clu * csz)
    rec0 = apply_fixup(f.read(rec_size))
    if rec0 is None:
        log("[FAIL] $MFT 记录 0 魔数异常"); return 3
    mft_size = runs_mft = None
    for off, atype, alen in attrs(rec0):
        if atype == 0x80 and rec0[off + 8]:
            mft_size = struct.unpack_from("<Q", rec0, off + 0x30)[0]
            rl = struct.unpack_from("<H", rec0, off + 0x20)[0]
            runs_mft = parse_runlist(rec0[off + rl_off: off + alen])
    if not mft_size:
        log("[FAIL] 无法取得 $MFT 大小"); return 3
    total = mft_size // rec_size
    log("$MFT=%.1f MB ⇒ %d 条记录" % (mft_size / 1048576, total))
    mft_data = b""
    for lcn, length in runs_mft:
        f.seek(lcn * csz); mft_data += f.read(length * csz)
    mft_data = mft_data[:mft_size]

    # 第一遍：对照（存活）+ 收集被删
    alive, deleted = [], []
    for idx in range(total):
        rec = mft_data[idx * rec_size:(idx + 1) * rec_size]
        if rec[:4] != b"FILE":
            continue
        r2 = apply_fixup(rec)
        if r2 is None:
            continue
        flags = struct.unpack_from("<H", r2, 0x16)[0]
        nm = file_name(r2)
        if nm and nm.lower().endswith(exts):
            (alive if flags & 1 else deleted).append((idx, nm))
    log("[对照] 存活(in_use=1)匹配后缀 %d 个，样本 %s" % (len(alive), [n for _, n in alive[:8]]))
    log("[对照] 若上数为 0 且卷上确有该类文件 ⇒ 解析器或卷参数有误，勿下「0 命中」结论")
    log("=== 被删(in_use=0)命中 ===")
    hits = 0
    for idx, nm in deleted:
        rec = apply_fixup(mft_data[idx * rec_size:(idx + 1) * rec_size])
        size = runs = None
        for off, atype, alen in attrs(rec):
            if atype == 0x80:
                if rec[off + 8]:
                    size = struct.unpack_from("<Q", rec, off + 0x30)[0]
                    rl = struct.unpack_from("<H", rec, off + 0x20)[0]
                    runs = parse_runlist(rec[off + rl_off: off + alen])
                else:
                    size = struct.unpack_from("<I", rec, off + 0x10)[0]; runs = None
        if size is None:
            continue
        hits += 1
        log("[HIT] #%d %s size=%d (%.2f MB) %s" % (idx, nm, size, size / 1048576,
            ("%d 段" % len(runs)) if runs else "resident"))
        if not runs:
            log("[SKIP] %s 驻留数据" % nm); continue
        outp = os.path.join(outdir, "%d_%s" % (idx, nm.replace("/", "_")))
        written = 0
        try:
            with open(outp, "wb") as out:
                for lcn, length in runs:
                    if written >= size:
                        break
                    take = min(length * csz, size - written)
                    if lcn is None:
                        out.write(b"\x00" * take)
                    else:
                        f.seek(lcn * csz); out.write(f.read(take))
                    written += take
            head = open(outp, "rb").read(16)
            log("    -> %s (%d B) 头部=%s" % (outp, written, head[:8].hex()))
        except Exception as ex:
            log("    [FAIL] %s" % ex)
    log("共命中 %d 条被删记录" % hits)
    log("[判据] 对照通过且 0 命中 ⇒ $MFT 元数据已清（重用/清除），常规恢复无入口（V-78）")
    f.close(); rep.close()
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except PermissionError:
        print("[FAIL] 权限不足：原始卷读取须管理员（实测非提权 Permission denied）"); sys.exit(4)
    except Exception:
        import traceback; traceback.print_exc(); sys.exit(1)
