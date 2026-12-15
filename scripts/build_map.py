#!/usr/bin/env python3
"""Turn world-atlas countries-110m.json (TopoJSON, Natural Earth) into Resources/world.json.

Usage: python3 -I scripts/build_map.py <countries-110m.json> <Countries.swift> <out.json>
Output: [{"code": "VN" or "", "rings": [[lon, lat, lon, lat, ...], ...]}]
ISO codes come from which outline contains the marker position in Countries.swift.
"""
import json, re, sys

# Markers that fall outside the simplified outline, or inside a neighbour's.
BY_NAME = {
    "Russia": "RU", "Fiji": "FJ", "Bahamas": "BS", "France": "FR", "Senegal": "SN", "Gambia": "GM", "Austria": "AT",
    "Spain": "ES", "New Caledonia": "NC", "New Zealand": "NZ", "China": "CN", "Italy": "IT", "Philippines": "PH",
    "Malaysia": "MY", "Fr. S. Antarctic Lands": "TF",
}
topo = json.load(open(sys.argv[1]))
centers = {m[1]: (float(m[3]), float(m[2])) for m in re.finditer(r"\b([A-Z]{2}) (-?[\d.]+) (-?[\d.]+)(?=[;\n])", open(sys.argv[2]).read())}
(sx, sy), (tx, ty) = topo["transform"]["scale"], topo["transform"]["translate"]
arcs = []
for arc in topo["arcs"]:
    x = y = 0
    points = []
    for dx, dy in arc:
        x += dx
        y += dy
        points.append((round(x * sx + tx, 2), round(y * sy + ty, 2)))
    arcs.append(points)


def ring(indexes):
    out = []
    for i in indexes:
        points = arcs[i] if i >= 0 else arcs[~i][::-1]
        out += points[1:] if out else points
    return out


def unwrap(r):
    """Keep a ring that crosses 180 degrees continuous, and repeat it on the other edge of the map."""
    out, shift = [r[0]], 0
    for (x1, _), (x2, y2) in zip(r, r[1:]):
        if abs(x2 - x1) > 180:
            shift += 360 if x1 > x2 else -360
        out.append((round(x2 + shift, 2), y2))
    xs = [x for x, _ in out]
    copies = [out]
    if max(xs) > 180:
        copies.append([(round(x - 360, 2), y) for x, y in out])
    if min(xs) < -180:
        copies.append([(round(x + 360, 2), y) for x, y in out])
    return copies


def inside(p, r):
    hit = False
    for (x1, y1), (x2, y2) in zip(r, r[1:] + r[:1]):
        if (y1 > p[1]) != (y2 > p[1]) and p[0] < (x2 - x1) * (p[1] - y1) / (y2 - y1) + x1:
            hit = not hit
    return hit


result, used, missing = [], {}, []
for g in topo["objects"]["countries"]["geometries"]:
    if g["properties"]["name"] == "Antarctica":
        continue
    polys = [g["arcs"]] if g["type"] == "Polygon" else g["arcs"]
    rings = [c for poly in polys for r in poly for c in unwrap(ring(r))]
    name = g["properties"]["name"]
    codes = [c for c, p in centers.items() if sum(inside(p, r) for r in rings) % 2]
    code = BY_NAME.get(name) or (codes[0] if len(codes) == 1 else "")
    if not code:
        missing.append((name, codes))
    assert not code or code not in used, f"{code}: {name} and {used.get(code)}"
    used[code] = name
    result.append({"code": code, "rings": [[v for p in r for v in p] for r in rings]})
json.dump(result, open(sys.argv[3], "w"), separators=(",", ":"))
print("unresolved:", missing)
print("mapping:", " ".join(f"{c}={n}" for c, n in sorted(used.items())))
