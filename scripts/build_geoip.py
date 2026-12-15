#!/usr/bin/env python3
"""Convert the DB-IP Lite country + ASN CSVs into the compact file the app loads.

Usage: python3 -I scripts/build_geoip.py <country.csv.gz> <asn.csv.gz> <out.bin>

Layout (little endian): magic "ANM1", five u32 counts (c4, c6, a4, a6, name
bytes), then for each table all starts, all ends, all values. IPv4 bounds are
u32; IPv6 bounds are the top 64 bits. Country value = two ASCII bytes (u16);
ASN value = u32 index into the newline separated name list.
"""
import csv, gzip, io, ipaddress, struct, sys
from array import array


def rows(path):
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        yield from csv.reader(f)


def build(path, value):
    v4, v6 = [], []
    for row in rows(path):
        val = value(row)
        if val is None:
            continue
        a, b = ipaddress.ip_address(row[0]), ipaddress.ip_address(row[1])
        if a.version == 4:
            table, s, e = v4, int(a), int(b)
        else:
            if int(a) & ((1 << 64) - 1):
                continue  # finer than /64: keep the first owner
            table, s, e = v6, int(a) >> 64, int(b) >> 64
        if table and table[-1][2] == val and table[-1][1] + 1 == s:
            table[-1][1] = e
        else:
            table.append([s, e, val])
    for t in (v4, v6):
        assert all(t[i][0] < t[i + 1][0] for i in range(len(t) - 1)), "not sorted"
    return v4, v6


names, index = [], {}


def country(row):
    return None if row[2] == "ZZ" else int.from_bytes(row[2].encode("ascii"), "little")


def asn(row):
    key = f"AS{row[2]}\t{row[3]}".replace("\n", " ")
    if key not in index:
        index[key] = len(names)
        names.append(key)
    return index[key]


def dump(out, table, bound, val):
    for i, code in ((0, bound), (1, bound), (2, val)):
        a = array(code, (r[i] for r in table))
        if sys.byteorder != "little":
            a.byteswap()
        out.write(a.tobytes())


c4, c6 = build(sys.argv[1], country)
a4, a6 = build(sys.argv[2], asn)
blob = "\n".join(names).encode()
with open(sys.argv[3], "wb") as out:
    out.write(b"ANM1" + struct.pack("<5I", len(c4), len(c6), len(a4), len(a6), len(blob)))
    dump(out, c4, "I", "H")
    dump(out, c6, "Q", "H")
    dump(out, a4, "I", "I")
    dump(out, a6, "Q", "I")
    out.write(blob)
print(f"country {len(c4)}+{len(c6)}, asn {len(a4)}+{len(a6)}, names {len(names)}")
