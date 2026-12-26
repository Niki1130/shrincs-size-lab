"""FXMSS size accounting and storage-only formats for the BIP 363 draft.
All eight profiles allocate exactly 256 leaves. The codecs assume external framing.
"""

from collections import Counter
from fractions import Fraction
from itertools import accumulate, groupby
from statistics import mean


def check(ok):
    if not ok:
        raise ValueError("Format or invariant violation")


def width(d):
    return (min(d, 32) + 7) // 8


def size(d):
    check(1 <= d <= 255)
    return 531 + width(d) + 16 * d


def depths(profile):
    """Leaf depths in signing order. See README for the profile definitions."""
    if profile == 0:
        return list(range(1, 256)) + [255]
    if profile == 1:
        return [8] * 256
    if profile in range(2, 6):
        r = profile - 1
        return list(range(1, r + 1)) + [r + 7] * r + [r + 8] * (256 - 2 * r)
    if profile == 6:
        return [1] + [3 + j.bit_length() for j in range(1, 256)]
    if profile == 7:
        # Keep 15 early leaves at depth 4 and one at depth 5.
        # Place 240 reserve leaves below the remaining node at depth 5.
        return [4] * 15 + [5] + [12] * 16 + [13] * 224
    raise ValueError("Unknown profile")


def coords(profile):
    """Return (depth, index). Use the draft's UX order or canonical prefix codes."""
    ds = depths(profile)
    check(len(ds) == 256 and sum(Fraction(1, 2**d) for d in ds) == 1)
    if profile == 0:
        return [(d, 1) for d in range(1, 256)] + [(255, 0)]
    pairs = []
    code = last = 0
    for d in ds:
        code <<= d - last
        check(0 <= code < 2 ** min(32, d))
        pairs.append((d, code))
        code += 1
        last = d
    check(code == 1 << last)
    return pairs


def paths(p):
    d, i = p
    return [(d - j, (i >> j) ^ 1) for j in range(d)]


def boundary(leaves):
    """Return external siblings once in canonical order."""
    closure = {(d - j, i >> j) for d, i in leaves for j in range(d + 1)}
    return sorted({(d, i ^ 1) for d, i in closure if d and (d, i ^ 1) not in closure})


def packet_size(profile, first, n):
    check(0 <= first < first + n <= 256)
    return 4 + 530 * n + 16 * len(boundary(coords(profile)[first : first + n]))


def integer(b):
    return int.from_bytes(b, "big")


def encode(raw):
    """Pack a record. The enclosing format must supply its encoded length."""
    check(len(raw) > 0)
    d = 255 - raw[0]
    if not d:
        check(len(raw) == 5777)
        return raw[1:]
    check(len(raw) == size(d))
    b = min(32, d)
    o = 17 + width(d)
    i = integer(raw[17:o])
    check(i < 2**b)
    q = (integer(raw[o : o + 2]) << b) + i
    return raw[1:17] + q.to_bytes((q.bit_length() + 7) // 8, "big") + raw[o + 2 :]


def decode(buf):
    if len(buf) == 5776:
        return b"\xff" + buf
    d, r = divmod(len(buf) - 528, 16)
    check(1 <= d <= 255 and r <= 2 + width(d))
    check(not r or buf[16] != 0)
    b = min(32, d)
    q = integer(buf[16 : 16 + r])
    check(q < (1 << (b + 16)))
    i = q % (1 << b)
    t = q >> b
    return (
        bytes([255 - d])
        + buf[:16]
        + i.to_bytes(width(d), "big")
        + t.to_bytes(2, "big")
        + buf[16 + r :]
    )


def selftest():
    n = 0
    for d in range(1, 256):
        for i in sorted({0, 1, (1 << min(32, d)) - 1}):
            for t in (0, 1, 127, 128, 255, 256, 65535):
                raw = (
                    bytes([255 - d])
                    + bytes(16)
                    + i.to_bytes(width(d), "big")
                    + t.to_bytes(2, "big")
                    + bytes(512 + 16 * d)
                )
                check(decode(encode(raw)) == raw and len(encode(raw)) < len(raw))
                n += 1
    for bad in (
        b"",
        bytes(545),
        bytes(16) + b"\x02" + bytes(530),
        bytes(551),
        bytes(5775),
    ):
        try:
            decode(bad)
        except ValueError:
            continue
        raise AssertionError("Noncanonical encoding accepted")
    check(decode(encode(b"\xff" + bytes(5776))) == b"\xff" + bytes(5776))
    return n


def summary():
    print("Single record round trips:", selftest())
    print("Mean raw bytes over first n uses of one key. Max and total span 256 uses.")
    print(
        "Profile |      1       4       8      16      32      64     128     256 | max | total"
    )
    totals = {}
    for p in range(8):
        pts = coords(p)
        lengths = [size(d) for d, i in pts]
        totals[p] = list(accumulate(lengths))
        print(
            f"{p:7} |"
            + "".join(
                f"{mean(lengths[:n]):8.2f}" for n in (1, 4, 8, 16, 32, 64, 128, 256)
            )
            + f" |{max(lengths):4} |{sum(lengths):7}"
        )
        print("  Leaf depths:", "1..255,255" if p == 0 else dict(Counter(depths(p))))
    check(totals[7][15] == 597 * 16)
    check(totals[1][-1] == 660 * 256 and totals[6][15] == 627 * 16)
    print("Storage batches from index 0, including four header bytes")
    for p in range(8):
        print(p, [(k, packet_size(p, 0, k)) for k in (2, 4, 8, 16, 32, 64, 128, 256)])
    check(packet_size(1, 0, 16) == 8548 and packet_size(7, 0, 16) == 8500)
    print(
        "Lowest cumulative size among eight profiles, ties favor the lowest profile ID"
    )
    winners = []
    for p, ns in groupby(
        range(1, 257), lambda n: min(totals, key=lambda profile: totals[profile][n - 1])
    ):
        ns = list(ns)
        winners.append((ns[0], ns[-1], p))
        print("  n =", ns[0], "to", ns[-1], "profile", p)
    check(winners == [(1, 7, 0), (8, 23, 7), (24, 63, 6), (64, 256, 1)])


if __name__ == "__main__":
    summary()
