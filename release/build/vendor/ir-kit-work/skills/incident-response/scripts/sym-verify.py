#!/usr/bin/env python3
"""ISF 符号表自检 —— 确认 metadata 键合法、banner 匹配依据存在、规模合理。

为什么需要：ISF 受 JSON Schema 强约束（metadata 的 oneOf 四分支各自
additionalProperties:false）。多一个键（例如 banner）就会让整张表判非法，
而表面症状只是 "symbol_table_name not fulfilled"，一行进程都出不来。

用法:
    python3 sym-verify.py <isf.json 或 isf.json.xz>
"""
# --- PLATFORM-HELP-GUARD ---
import sys as _help_sys
if any(_a in ("--help", "-h", "help") for _a in _help_sys.argv[1:]):
    print(__doc__ or ("usage: python " + _help_sys.argv[0]))
    _help_sys.exit(0)
# --- END PLATFORM-HELP-GUARD ---
import base64
import json
import lzma
import sys

if len(sys.argv) < 2:
    sys.exit(__doc__)

path = sys.argv[1]
if path.endswith(".xz"):
    with lzma.open(path, "rt") as fh:
        d = json.load(fh)
else:
    with open(path, "r") as fh:
        d = json.load(fh)

md = sorted(d.get("metadata", {}).keys())
extra = [k for k in md if k not in ("format", "producer", "linux", "windows", "mac")]
print("metadata 键       :", md)
print("metadata 合法     :", "OK" if not extra else "BAD 含非法键 %s" % extra)

lb = d.get("symbols", {}).get("linux_banner", {}).get("constant_data")
print("linux_banner 存在 :", "OK" if lb else "MISSING(Volatility 无法匹配)")
if lb:
    raw = base64.b64decode(lb)
    print("banner 前 120 字节:", raw[:120].decode("utf-8", "replace").strip())

print("符号数            :", len(d.get("symbols", {})))
print("基础类型数        :", len(d.get("base_types", {})))
print("用户类型数        :", len(d.get("user_types", {})))

ok = (not extra) and bool(lb)
sys.exit(0 if ok else 1)
