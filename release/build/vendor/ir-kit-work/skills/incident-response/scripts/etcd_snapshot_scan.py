#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""etcd 快照离线取数 · 纯 Python 只读解析器（零第三方依赖）

用途：应急现场拿到 etcd 快照（`etcdctl snapshot save`）或热拷的
`/var/lib/etcd/member/snap/db` 后，在**没有 bbolt / go / etcdctl** 的分析机上
枚举 key 空间、还原每个对象的 create/mod revision、并读取被删对象的名字与删除 revision。

适用：etcd 3.4 ~ 3.7（bbolt 页格式 v2 + mvccpb.KeyValue）

用法：
  python3 etcd_snapshot_scan.py <db> --stat
  python3 etcd_snapshot_scan.py <db> --ns /registry/                    # 按资源类型统计
  python3 etcd_snapshot_scan.py <db> --ns /registry/clusterrolebindings/ --since 840000
  python3 etcd_snapshot_scan.py <db> --key /registry/secrets/kube-system/x
  python3 etcd_snapshot_scan.py <db> --key /registry/... --latest       # ALIVE/DELETED/MISS
  python3 etcd_snapshot_scan.py <db> --ns /registry/ --json out.json

★ 只读：全程 rb 打开，绝不改写原文件。
★ 现场纪律：
  1) 热拷的 `member/snap/db` 会漏「最近未刷盘」的写入 —— 优先用 `etcdctl snapshot save`；
  2) `etcdutl snapshot status` 对热拷同样返回 0，**不能**用它判「快照是一致的」；
  3) 压缩(compaction)会清除 tombstone，删除证据有保质期 —— 取证期间不要跑 compact。
"""
import argparse
import json
import struct
import sys

MAGIC = 0xED0CDAED
BRANCH_FLAG = 0x01
LEAF_FLAG = 0x02
BUCKET_LEAF_FLAG = 0x01


def fnv64a(data):
    h = 0xcbf29ce484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h


class Bolt(object):
    """bbolt 只读访问器。"""

    def __init__(self, path):
        self.f = open(path, "rb")
        head = self.f.read(4096 * 2)
        if len(head) < 4096:
            raise SystemExit("文件太小，不是 bbolt 数据文件")
        self.page_size = 4096
        metas = []
        for off in (0, 4096):
            if len(head) >= off + 4096:
                m = self._parse_meta(head[off:off + 4096])
                if m:
                    metas.append(m)
        if not metas:
            raise SystemExit("两个 meta 页都无效（magic/version 不匹配）—— 不是 bbolt 文件？")
        self.metas = metas
        self.meta = max(metas, key=lambda m: m["txid"])
        self.page_size = self.meta["page_size"] or 4096
        self.root_pgid = self.meta["root_pgid"]

    @staticmethod
    def _parse_meta(buf):
        magic, version, page_size, mflags = struct.unpack_from("<IIII", buf, 16)
        if magic != MAGIC or version != 2:
            return None
        root_pgid, root_seq, freelist, pgid, txid, checksum = struct.unpack_from(
            "<QQQQQQ", buf, 32)
        return {
            "page_size": page_size, "root_pgid": root_pgid, "txid": txid,
            "checksum": checksum, "checksum_ok": fnv64a(buf[16:16 + 56]) == checksum,
        }

    def page(self, pgid):
        self.f.seek(pgid * self.page_size)
        hdr = self.f.read(16)
        if len(hdr) < 16:
            raise SystemExit("page %d 越界" % pgid)
        pid, flags, count, overflow = struct.unpack("<QHHI", hdr)
        body = self.f.read((overflow + 1) * self.page_size - 16)
        return pid, flags, count, body

    def iter_leaf(self, pgid, depth=0):
        if depth > 64:
            return
        _pid, flags, count, body = self.page(pgid)
        if flags & LEAF_FLAG:
            for i in range(count):
                base = i * 16
                eflags, pos, ksize, vsize = struct.unpack_from("<IIII", body, base)
                kstart = base + pos
                key = body[kstart:kstart + ksize]
                val = body[kstart + ksize:kstart + ksize + vsize]
                if eflags & BUCKET_LEAF_FLAG and len(val) >= 16:
                    sub_pgid, _seq = struct.unpack_from("<QQ", val, 0)
                    # ★ v2.9.3 修正：**保留 val**。sub_pgid==0 表示这是 bbolt 的
                    #   inline bucket，条目就内联在 val 里；此前这里 yield b"" 把它丢了，
                    #   导致 authUsers / members / lease / meta 一律读不到（全包级判据盲区）。
                    yield key, val, True, sub_pgid
                else:
                    yield key, val, False, None
        elif flags & BRANCH_FLAG:
            for i in range(count):
                base = i * 16
                _pos, _ksize, child = struct.unpack_from("<IIQ", body, base)
                for item in self.iter_leaf(child, depth + 1):
                    yield item

    def iter_bucket(self, sub_pgid, val, depth=0):
        """读子桶条目（统一入口）。
        - sub_pgid != 0：普通桶，走页链；
        - sub_pgid == 0：**inline bucket** —— 布局 = bucketHeader(16B: root,seq)
          + page header(16B: id,flags,count,overflow) + 元素表。
        """
        if sub_pgid:
            for item in self.iter_leaf(sub_pgid):
                yield item
            return
        if not val or len(val) < 32 or depth > 4:
            return
        page = val[16:]
        _pid, pflags, count, _ovf = struct.unpack_from("<QHHI", page, 0)
        if not pflags & LEAF_FLAG:
            return
        body = page[16:]
        for i in range(count):
            base = i * 16
            if base + 16 > len(body):
                return
            eflags, pos, ksize, vsize = struct.unpack_from("<IIII", body, base)
            kstart = base + pos
            key = body[kstart:kstart + ksize]
            v = body[kstart + ksize:kstart + ksize + vsize]
            if eflags & BUCKET_LEAF_FLAG and len(v) >= 16:
                sp, _sq = struct.unpack_from("<QQ", v, 0)
                yield key, v, True, sp
            else:
                yield key, v, False, None


def read_varint(buf, i):
    shift = 0
    val = 0
    while True:
        b = buf[i]
        val |= (b & 0x7F) << shift
        i += 1
        if not b & 0x80:
            return val, i
        shift += 7


def decode_kv(buf):
    """mvccpb.KeyValue → dict（只解需要的字段）"""
    i, n, out = 0, len(buf), {}
    while i < n:
        try:
            tag, i = read_varint(buf, i)
        except IndexError:
            return None
        fnum, wtype = tag >> 3, tag & 7
        if wtype == 0:
            out[fnum], i = read_varint(buf, i)
        elif wtype == 2:
            ln, i = read_varint(buf, i)
            if i + ln > n:
                return None
            out[fnum] = buf[i:i + ln]
            i += ln
        elif wtype == 5:
            out[fnum] = buf[i:i + 4]
            i += 4
        elif wtype == 1:
            out[fnum] = buf[i:i + 8]
            i += 8
        else:
            return None
    key = out.get(1)
    if key is None:
        return None
    return {"key": key.decode("utf-8", "replace"),
            "create_rev": out.get(2, 0), "mod_rev": out.get(3, 0),
            "version": out.get(4, 0), "value": out.get(5, b""), "lease": out.get(6, 0)}


class Snapshot(object):
    def __init__(self, path):
        self.bolt = Bolt(path)
        self.entries = []
        self.max_rev = 0
        self._load()

    def _load(self):
        tops = {}
        for key, val, is_bucket, sub in self.bolt.iter_leaf(self.bolt.root_pgid):
            if is_bucket:
                tops[key.decode("utf-8", "replace")] = (sub, val)
        if "key" not in tops:
            raise SystemExit("找不到 bucket 'key' —— 这不是 etcd 数据文件")
        self.tops = tops
        self.inline = sorted(n for n, (sub, _v) in tops.items() if sub == 0)
        for bkey, val, _isb, _sub in self.bolt.iter_bucket(*tops["key"]):
            kv = decode_kv(val)
            if not kv:
                continue
            # ★ bbolt key = 主rev(8B BE) + '_' + 子rev(8B BE)
            #   tombstone 的 protobuf 只有 key、**没有 revision**（全 0），
            #   删除时间只能从这里还原。
            if len(bkey) >= 17:
                main_rev = struct.unpack(">Q", bkey[:8])[0]
                sub_rev = struct.unpack(">Q", bkey[9:17])[0]
            else:
                main_rev, sub_rev = 0, 0
            if not kv["mod_rev"]:
                kv["mod_rev"] = main_rev
                kv["rev_from"] = "bbolt_key"
            else:
                kv["rev_from"] = "protobuf"
            kv["sub_rev"] = sub_rev
            self.entries.append(kv)
            self.max_rev = max(self.max_rev, kv["mod_rev"])

    def latest(self, prefix=None):
        m = {}
        for kv in self.entries:
            if prefix and not kv["key"].startswith(prefix):
                continue
            cur = m.get(kv["key"])
            if cur is None or kv["mod_rev"] > cur["mod_rev"]:
                m[kv["key"]] = kv
        return m

    def history(self, key):
        return sorted([kv for kv in self.entries if kv["key"] == key],
                      key=lambda x: x["mod_rev"])

    def bucket(self, name):
        """列出任意顶层桶的条目（含 inline bucket）。"""
        tops = getattr(self, "tops", {})
        if name not in tops:
            return None
        return list(self.bolt.iter_bucket(*tops[name]))

    def meta_u64(self):
        """meta 桶的计数字段。★ 实测（v2.9.3）：值不是裸 8B，而是 **17 字节复合键**
        = 主 rev(8B 大端) + `_` + 子 rev(8B 大端)，与 bbolt key 同一编码。
        `finishedCompactRev` 就在这里 ⇒ 压缩本身留痕。"""
        out = {}
        rows = self.bucket("meta") or []
        for k, v, isb, _sub in rows:
            if isb:
                continue
            name = k.decode("utf-8", "replace")
            if len(v) >= 17 and v[8:9] == b"_":
                main = struct.unpack(">Q", v[:8])[0]
                sub = struct.unpack(">Q", v[9:17])[0]
                out[name] = main if not sub else "%d/%d" % (main, sub)
            elif len(v) == 8:
                out[name] = struct.unpack(">Q", v)[0]
            else:
                out[name] = v
        return out


def main():
    ap = argparse.ArgumentParser(description="etcd 快照离线取数（只读）")
    ap.add_argument("db")
    ap.add_argument("--stat", action="store_true")
    ap.add_argument("--ns", help="key 前缀，如 /registry/secrets/")
    ap.add_argument("--key", help="精确 key")
    ap.add_argument("--latest", action="store_true", help="只输出最新态（机器可读）")
    ap.add_argument("--since", type=int, default=0, help="只列 mod_rev >= N")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--json", help="把 --ns 的结果导出为 JSON")
    ap.add_argument("--bucket", help="列任意顶层桶（key/auth/authUsers/members/lease/meta …）")
    a = ap.parse_args()

    s = Snapshot(a.db)

    if a.bucket:
        rows = s.bucket(a.bucket)
        if rows is None:
            print("[MISS] 无此桶：%s（可用：%s）"
                  % (a.bucket, ", ".join(sorted(getattr(s, "tops", {})))))
            return
        print("桶 %s ：%d 条" % (a.bucket, len(rows)))
        for k, v, isb, sub in rows:
            if isb:
                print("  [子桶] %-28r sub_pgid=%s" % (k, sub))
                continue
            if len(v) == 8:
                print("  %-28r = %d  (0x%016x)" % (k, struct.unpack(">Q", v)[0],
                                                   struct.unpack(">Q", v)[0]))
            else:
                try:
                    txt = v.decode("utf-8")
                    print("  %-28r = %s" % (k, txt[:160]))
                except UnicodeDecodeError:
                    print("  %-28r = 0x%s" % (k, v[:48].hex()))
        return

    if a.stat or not (a.ns or a.key):
        tomb = [kv for kv in s.entries if not kv["value"]]
        print("文件            : %s" % a.db)
        print("bbolt txid      : %d" % s.bolt.meta["txid"])
        print("meta 校验       : %s" % s.bolt.meta["checksum_ok"])
        print("页大小          : %d" % s.bolt.page_size)
        print("key 桶条目      : %d（含历史版本与 tombstone）" % len(s.entries))
        print("最大 mod_rev    : %d" % s.max_rev)
        print("有效值条目      : %d" % (len(s.entries) - len(tomb)))
        print("tombstone       : %d" % len(tomb))
        print("不同 key 总数   : %d" % len({kv["key"] for kv in s.entries}))
        _m = s.meta_u64()
        print("inline 桶       : %s" % (", ".join(getattr(s, "inline", [])) or "无"))
        print("finishedCompactRev : %s"
              % (_m.get("finishedCompactRev", "未记录(0 或不可读)")))
        print("scheduledCompactRev: %s"
              % (_m.get("scheduledCompactRev", "未记录(0 或不可读)")))
        if not (a.ns or a.key):
            return

    if a.key:
        rows = s.history(a.key)
        if not rows:
            if a.latest:
                print("MISS rev=0")
                return
            print("[MISS] %s" % a.key)
            print("★ 不在本快照：可能①从未创建 ②已被压缩 ③快照早于创建 ④热拷漏了未刷盘的写入")
            return
        if a.latest:
            kv = rows[-1]
            print("%s rev=%d create_rev=%d version=%d"
                  % ("ALIVE" if kv["value"] else "DELETED",
                     kv["mod_rev"], kv["create_rev"], kv["version"]))
            return
        print("%-12s %-12s %-8s %-6s %-10s %s"
              % ("mod_rev", "create_rev", "version", "lease", "rev来源", "状态"))
        for kv in rows:
            print("%-12d %-12d %-8d %-6d %-10s %s"
                  % (kv["mod_rev"], kv["create_rev"], kv["version"], kv["lease"],
                     kv["rev_from"], "存活" if kv["value"] else "删除(tombstone)"))
        return

    prefix = a.ns
    m = s.latest(prefix)
    alive = {k: v for k, v in m.items() if v["value"]}

    if prefix.rstrip("/") == "/registry":
        counts = {}
        for k in alive:
            rest = k[len(prefix):] if k.startswith(prefix) else k
            t = rest.split("/")[0] if "/" in rest else rest
            counts[t] = counts.get(t, 0) + 1
        print("%-32s %s" % ("资源类型", "存活对象数"))
        for t, c in sorted(counts.items(), key=lambda x: -x[1]):
            print("%-32s %d" % (t, c))
        print("%-32s %d" % ("合计", sum(counts.values())))
    else:
        rows = sorted(alive.values(), key=lambda x: x["mod_rev"])
        if a.since:
            rows = [r for r in rows if r["mod_rev"] >= a.since]
        for i, kv in enumerate(rows, 1):
            print("%-9d  v%-6d  %s" % (kv["mod_rev"], kv["version"], kv["key"]))
            if a.limit and i >= a.limit:
                print("... (limit %d)" % a.limit)
                break
        print("[存活 %d 条]" % len(rows))

    if a.json:
        data = {k: {"mod_rev": v["mod_rev"], "create_rev": v["create_rev"],
                    "version": v["version"], "alive": bool(v["value"]),
                    "size": len(v["value"])} for k, v in m.items()}
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
        print("[json] %s (%d keys)" % (a.json, len(data)))


if __name__ == "__main__":
    sys.exit(main())
