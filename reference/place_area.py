#!/usr/bin/env python3
"""The packed area of a schedule for a place (downlink.proto ConfigFragment.place_area):
one corner and small offsets. The reference the collar, the website, the app
and the server are held to through test_vectors/place_area_v1.json.

Corners are (lat_e7, lon_e7) integers. Integer arithmetic only, so every
language gives the same bytes.

    python3 place_area.py            rewrite the vectors
    python3 place_area.py --check    exit 1 if they are stale
"""
import json
import os
import struct
import sys

MIN_CORNERS, MAX_CORNERS = 3, 24
BITS = (8, 10, 12)
HEAD = 13
PIECE = 15
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir,
                   "test_vectors", "place_area_v1.json")


def length(n, code):
    return HEAD + (n * 2 * BITS[code] + 7) // 8


def unpack(b):
    """The corners, or None when the bytes are not a packed area."""
    if len(b) < HEAD:
        return None
    lat0, lon0, h, w, c = struct.unpack("<iiHHB", bytes(b[:HEAD]))
    n, code = (c & 31) + MIN_CORNERS, (c >> 5) & 3
    if c & 128 or code > 2 or n > MAX_CORNERS or len(b) != length(n, code) or not h or not w:
        return None
    if lat0 < -9000000 or lat0 * 100 + h * 1000 > 900000000:
        return None
    if lon0 < -18000000 or lon0 * 100 + w * 1000 > 1800000000:
        return None
    v, bits = int.from_bytes(bytes(b[HEAD:]), "little"), BITS[code]
    top = (1 << bits) - 1
    out = []
    for i in range(n):
        y, x = (v >> (2 * i * bits)) & top, (v >> ((2 * i + 1) * bits)) & top
        out.append((lat0 * 100 + (y * h * 1000 + top // 2) // top,
                    lon0 * 100 + (x * w * 1000 + top // 2) // top))
    if v >> (2 * n * bits):
        return None
    return out


def pack(corners, code):
    """The bytes at offset size BITS[code]. The caller has checked the shape."""
    n = len(corners)
    if not MIN_CORNERS <= n <= MAX_CORNERS:
        raise ValueError("corners")
    lats, lons = [c[0] for c in corners], [c[1] for c in corners]
    lat0, lon0 = min(lats) // 100, min(lons) // 100
    h = max(1, -(-(max(lats) - lat0 * 100) // 1000))
    w = max(1, -(-(max(lons) - lon0 * 100) // 1000))
    if h > 65535 or w > 65535:
        raise ValueError("too large")
    # The box is rounded outward and may pass a pole or the 180 degree line.
    lat0 = min(lat0, 9000000 - h * 10)
    lon0 = min(lon0, 18000000 - w * 10)
    bits, v = BITS[code], 0
    top = (1 << bits) - 1
    for i, (la, lo) in enumerate(corners):
        y = min(top, ((la - lat0 * 100) * top + h * 500) // (h * 1000))
        x = min(top, ((lo - lon0 * 100) * top + w * 500) // (w * 1000))
        v |= y << (2 * i * bits) | x << ((2 * i + 1) * bits)
    return struct.pack("<iiHHB", lat0, lon0, h, w, (n - MIN_CORNERS) | code << 5) + \
        v.to_bytes(length(n, code) - HEAD, "little")


def pieces(area_index, packed):
    """The place_area field of each fragment that carries one area."""
    return [bytes([area_index << 4 | i // PIECE]) + packed[i:i + PIECE] for i in range(0, len(packed), PIECE)]


# A ring of unit offsets in thousandths, so no trigonometry is needed.
_RING = [(0, 1000), (259, 966), (500, 866), (707, 707), (866, 500), (966, 259),
         (1000, 0), (966, -259), (866, -500), (707, -707), (500, -866), (259, -966),
         (0, -1000), (-259, -966), (-500, -866), (-707, -707), (-866, -500), (-966, -259),
         (-1000, 0), (-966, 259), (-866, 500), (-707, 707), (-500, 866), (-259, 966)]


def ring(lat_e7, lon_e7, r_e7, n):
    step = 24 // n
    return [(lat_e7 + r_e7 * a // 1000, lon_e7 + r_e7 * b // 1000) for a, b in _RING[::step][:n]]


def vectors():
    places = [("triangle", ring(10000000, 20000000, 9000, 3)),
              ("north and west, 24 corners", ring(449000000, -1106000000, 180000, 24)),
              ("south and west, 24 corners", ring(-150000000, -560000000, 900000, 24)),
              ("south and east, 12 corners", ring(-13000000, 368000000, 90000, 12)),
              ("across the equator and Greenwich", ring(0, 0, 450000, 8)),
              ("large, 24 corners", ring(680000000, -1500000000, 4500000, 24)),
              ("beside the 180 degree line", ring(-170000000, 1799900000, 99000, 6)),
              ("smallest box", [(10000000, 20000000), (10000900, 20000000), (10000900, 20000900)])]
    good = []
    for name, c in places:
        for code in range(3):
            b = pack(c, code)
            good.append({"name": name, "bits": BITS[code], "corners_e7": [list(p) for p in c],
                         "packed": b.hex(), "unpacked_e7": [list(p) for p in unpack(b)]})
    ok = bytes(pack(places[1][1], 1))
    mut = lambda i, v: (ok[:i] + bytes([v]) + ok[i + 1:]).hex()
    tri = pack(places[0][1], 1)
    bad = [{"name": "empty", "packed": ""},
           {"name": "cut short", "packed": ok[:-1].hex()},
           {"name": "one byte more", "packed": (ok + b"\0").hex()},
           {"name": "head only", "packed": ok[:HEAD].hex()},
           {"name": "bit 7 set", "packed": mut(12, ok[12] | 128)},
           {"name": "offset size 3", "packed": mut(12, ok[12] | 96)},
           {"name": "25 corners", "packed": (ok[:12] + bytes([22]) + bytes(50)).hex()},
           {"name": "height 0", "packed": (ok[:8] + b"\0\0" + ok[10:]).hex()},
           {"name": "width 0", "packed": (ok[:10] + b"\0\0" + ok[12:]).hex()},
           {"name": "spare bits set", "packed": (tri[:-1] + bytes([tri[-1] | 128])).hex()},
           {"name": "past the pole", "packed": (struct.pack("<i", 8999999) + ok[4:]).hex()},
           {"name": "past 180 degrees", "packed": (ok[:4] + struct.pack("<i", 17999999) + ok[8:]).hex()}]
    for v in good:
        assert len(v["corners_e7"]) == len(v["unpacked_e7"])
    for v in bad:
        assert unpack(bytes.fromhex(v["packed"])) is None, v["name"]
    return {"version": 1, "good": good, "bad": bad}


if __name__ == "__main__":
    text = json.dumps(vectors(), indent=1) + "\n"
    if "--check" in sys.argv:
        sys.exit(0 if os.path.exists(OUT) and open(OUT).read() == text else "place_area_v1.json is stale")
    open(OUT, "w").write(text)
