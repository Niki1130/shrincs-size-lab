"""Public synthetic examples only. Never use these deterministic seeds for funds.
Tests exercise an unmodified draft verifier and storage round trips. No wallet state.
"""

import hashlib
import importlib.util
import sys
from pathlib import Path
from statistics import mean

from fetch_reference import DIGEST
from model import (
    boundary,
    check,
    coords,
    decode,
    encode,
    packet_size,
    paths,
    selftest,
    size,
    width,
)


def load_reference():
    path = Path(__file__).resolve().with_name("shrincs.py")
    if not path.is_file():
        raise SystemExit("Run python3 fetch_reference.py first.")
    data = path.read_bytes()
    check(hashlib.sha256(data).hexdigest() == DIGEST)
    spec = importlib.util.spec_from_file_location("shrincs", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


s = load_reference()
ctx = b"lab"


def parent(pk_seed, d, i, left, right):
    return s.H(pk_seed, s.FxmssTree(255 - d, i), left + right)


def digest(pk, msg, d, i, R):
    bound = bytes([0, len(ctx)]) + ctx + pk[16:32] + msg
    return s.H_msg_sf(R, pk[:16], pk[32:], 255 - d, i, bound)


def ordinary(p, R, wots, auth):
    d, i = p
    return bytes([255 - d]) + R + i.to_bytes(width(d), "big") + wots + auth


def make_samples(profile):
    """Generate one ordered deterministic set of test records per profile."""
    leaves = coords(profile)
    # Experimental IDs 2..7 have no official assignment.
    depth = max(d for d, i in leaves)
    seed = hashlib.shake_256(
        b"BIP363-public-shape-experiment" + bytes([profile])
    ).digest(48)
    private, prf, ps = seed[:16], seed[16:32], seed[32:]
    if profile < 2:
        sk, pk_ref = s.shrincs_keygen(seed, bytes([profile, depth]))
        slroot = pk_ref[16:32]
    else:
        slroot = s.xmss_node(
            private, 0, s.SPHX_XMSS_HEIGHT, ps, s.SPHX_LAYER_COUNT - 1, 0
        )
    # Build the custom tree locally with the reference node functions.
    nodes = {
        (d, i): s.wots_c_pubkey_gen(private, ps, 255 - d, i, profile, depth)
        for d, i in leaves
    }
    for d, i in sorted(leaves, reverse=True):
        while d and (d, i ^ 1) in nodes and (d - 1, i // 2) not in nodes:
            a = (d, i & ~1)
            b = (d, i | 1)
            d, i = d - 1, i // 2
            nodes[d, i] = parent(ps, d, i, nodes[a], nodes[b])
    check(len(nodes) == 511)
    pk = ps + slroot + nodes[0, 0]
    if profile < 2:
        check(pk_ref == pk)
    messages = []
    signatures = []
    for j, (d, i) in enumerate(leaves):
        msg = hashlib.sha256(b"public-lab-only" + bytes([profile, j])).digest()
        if profile < 2 and j in (0, 1, 7, 128, 255):
            raw = s.shrincs_sign(msg, ctx, sk, j, None)
        else:
            bound = bytes([0, len(ctx)]) + ctx + slroot + msg
            R = s.PRF_msg_sf(prf, ps, 255 - d, i, bound)
            w = s.wots_c_sign(
                digest(pk, msg, d, i, R), private, ps, 255 - d, i, profile, depth
            )
            check(isinstance(w, bytes))
            raw = ordinary((d, i), R, w, b"".join(nodes[q] for q in paths((d, i))))
        check(len(raw) == size(d) and s.shrincs_verify(msg, raw, ctx, pk))
        check(decode(encode(raw)) == raw)
        messages.append(msg)
        signatures.append(raw)
    return pk, messages, signatures


def pack(profile, first, raws):
    """Requires previously verified, consecutive records for one key in leaf order."""
    n = len(raws)
    check(0 <= first < first + n <= 256)
    leaves = coords(profile)[first : first + n]
    result = bytearray([1, profile, first, n - 1])
    nodes = {}
    for (d, i), raw in zip(leaves, raws):
        off = 17 + width(d)
        check(
            len(raw) == size(d)
            and raw[0] == 255 - d
            and int.from_bytes(raw[17:off], "big") == i
        )
        result += raw[1:17] + raw[off : off + 514]
        for j, q in enumerate(paths((d, i))):
            a = off + 514 + 16 * j
            v = raw[a : a + 16]
            check(nodes.setdefault(q, v) == v)
    for q in boundary(leaves):
        result += nodes[q]
    check(len(result) == packet_size(profile, first, n))
    return bytes(result)


def unpack(pk, msgs, pkt):
    check(len(pk) == 48 and len(pkt) >= 4 and pkt[0] == 1)
    profile, first, n1 = pkt[1:4]
    n = n1 + 1
    check(n == len(msgs) and len(pkt) == packet_size(profile, first, n))
    leaves = coords(profile)[first : first + n]
    frontier = boundary(leaves)
    nodes = {}
    for j, ((d, i), msg) in enumerate(zip(leaves, msgs)):
        a = 4 + 530 * j
        R, w = pkt[a : a + 16], pkt[a + 16 : a + 530]
        leaf = s.wots_c_pubkey_from_sig(
            w, digest(pk, msg, d, i, R), pk[:16], 255 - d, i
        )
        check(leaf is not None)
        nodes[d, i] = leaf
    a = 4 + 530 * n
    for j, q in enumerate(frontier):
        nodes[q] = pkt[a + 16 * j : a + 16 * (j + 1)]
    active = set(nodes)
    for depth in range(max(d for d, i in active), 0, -1):
        for d, i in sorted(q for q in active if q[0] == depth and q[1] % 2 == 0):
            check((d, i + 1) in active and (d - 1, i // 2) not in nodes)
            nodes[d - 1, i // 2] = parent(
                pk[:16], d - 1, i // 2, nodes[d, i], nodes[d, i + 1]
            )
            active.remove((d, i))
            active.remove((d, i + 1))
            active.add((d - 1, i // 2))
    check(active == {(0, 0)} and nodes[0, 0] == pk[32:])
    out = []
    for j, (p, msg) in enumerate(zip(leaves, msgs)):
        a = 4 + 530 * j
        raw = ordinary(
            p,
            pkt[a : a + 16],
            pkt[a + 16 : a + 530],
            b"".join(nodes[q] for q in paths(p)),
        )
        check(s.shrincs_verify(msg, raw, ctx, pk))
        out.append(raw)
    return out


def reject(f, *args):
    try:
        f(*args)
    except ValueError:
        return
    raise AssertionError("Invalid batch accepted")


def test_shapes():
    print("Single record round trips:", selftest())
    trials = [
        (0, 2),
        (0, 4),
        (0, 8),
        (0, 16),
        (0, 32),
        (0, 64),
        (0, 128),
        (0, 256),
        (3, 16),
        (91, 17),
        (249, 7),
    ]
    for profile in range(8):
        pk, msgs, raws = make_samples(profile)
        compact = [len(encode(r)) for r in raws]
        print(
            "Profile",
            profile,
            "signatures",
            len(raws),
            "raw",
            sum(map(len, raws)),
            "packed",
            sum(compact),
            "first",
            compact[0],
            "mean packed",
            round(mean(compact), 4),
        )
        for first, k in trials:
            ms = msgs[first : first + k]
            originals = raws[first : first + k]
            pkt = pack(profile, first, originals)
            check(unpack(pk, ms, pkt) == originals)
            print(
                "  Start, count, raw, batch:",
                first,
                k,
                sum(map(len, originals)),
                len(pkt),
            )
            reject(unpack, pk, ms, pkt[:-1])
            reject(unpack, pk, ms, pkt + b"x")
            if first == 0 and k == 16:
                reject(unpack, pk, ms[::-1], pkt)
                reject(unpack, pk, ms, pkt[:-1] + bytes([pkt[-1] ^ 1]))
    print(
        "2048 stateful signatures verified, 88 batches restored exactly, 192 rejection tests passed."
    )


# Batch type 2 deduplicates identical records in unchanged stateless signatures.
# At most 256 records per batch. No persistent signing state.
def slots(pk, m, R):
    bound = bytes([0, len(ctx)]) + ctx + pk[32:] + m
    _, tree, i = s.slh_dsa_digest_message(R, pk[:16], pk[16:32], bound)
    for layer in range(5):
        yield (layer, tree, -1, i), 560
        for h in range(9):
            yield (layer, tree, h, (i >> h) ^ 1), 16
        i = tree % 512
        tree >>= 9


def pack_sl(pk, ms, raws):
    check(1 <= len(raws) == len(ms) <= 256)
    known = {}
    out = bytearray([2, len(ms) - 1])
    for m, raw in zip(ms, raws):
        check(len(raw) == 5777 and raw[0] == 255 and s.shrincs_verify(m, raw, ctx, pk))
        out += raw[1:2257]
        pos = 2257
        for q, n in slots(pk, m, raw[1:17]):
            val = raw[pos : pos + n]
            pos += n
            if q not in known:
                known[q] = val
                out += val
            else:
                check(known[q] == val)
        check(pos == 5777)
    return bytes(out)


def unpack_sl(pk, ms, pkt):
    check(len(pk) == 48 and len(pkt) >= 2 and pkt[0] == 2 and len(ms) == pkt[1] + 1)
    pos = 2
    known = {}
    restored = []
    for m in ms:
        check(pos + 2256 <= len(pkt))
        r = bytearray(b"\xff" + pkt[pos : pos + 2256])
        pos += 2256
        for q, n in slots(pk, m, bytes(r[1:17])):
            if q not in known:
                check(pos + n <= len(pkt))
                known[q] = pkt[pos : pos + n]
                pos += n
            r += known[q]
        check(s.shrincs_verify(m, bytes(r), ctx, pk))
        restored.append(bytes(r))
    check(pos == len(pkt))
    return restored


def expected_sl(k):
    from fractions import Fraction

    def occupied(N):
        return N * (1 - Fraction(N - 1, N) ** k)

    return (
        2
        + 2256 * k
        + sum(
            560 * occupied(512**level)
            + 16 * sum(occupied(512**level // (2**h)) for h in range(9))
            for level in range(1, 6)
        )
    )


def test_stateless():
    seed = hashlib.shake_256(b"BIP363-example-stateless-v1").digest(48)
    sk, pk = s.shrincs_keygen(seed, bytes([1, 1]))
    msgs = [b"example-stateless-" + str(i).encode("ascii") for i in range(16)]
    sigs = [s.shrincs_sign(m, ctx, sk, None, None) for m in msgs]
    for m, raw in zip(msgs, sigs):
        check(decode(encode(raw)) == raw and s.shrincs_verify(m, raw, ctx, pk))
    for k in (2, 4, 8, 16):
        pkt = pack_sl(pk, msgs[:k], sigs[:k])
        check(unpack_sl(pk, msgs[:k], pkt) == sigs[:k])
        reject(unpack_sl, pk, msgs[:k], pkt[:-1])
        reject(unpack_sl, pk, msgs[:k], pkt + b"x")
        reject(unpack_sl, pk, msgs[:k], pkt[:2] + bytes([pkt[2] ^ 1]) + pkt[3:])
        print(
            "k, raw, batch, savings %, model expectation",
            k,
            5777 * k,
            len(pkt),
            round(100 * (1 - len(pkt) / (5777 * k)), 3),
            round(float(expected_sl(k)), 2),
        )
    print(
        "16 stateless signatures verified, 4 batches restored exactly, 12 rejection tests passed."
    )
    for k in (16, 64, 256):
        print("Model", k, "mean per signature", round(float(expected_sl(k) / k), 3))


if __name__ == "__main__":
    test_stateless()
    test_shapes()
