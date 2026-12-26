"""Digit counts and rank tests only. No signing scheme is implemented here.
See Zhang, Cui and Yu (2023), cited in README.
"""

from itertools import product
from math import comb
from random import Random


def check(ok):
    if not ok:
        raise ValueError("Invalid rank or codeword")


def upto(m, b, s):
    """Number of m-digit words over range(b) with sum at most s.
    Inclusion-exclusion without a persistent lookup table."""
    if s < 0:
        return 0
    if s >= m * (b - 1):
        return b**m
    if 2 * s > m * (b - 1):
        return b**m - upto(m, b, m * (b - 1) - s - 1)
    return sum(
        (-1) ** j * comb(m, j) * comb(s - j * b + m, m) for j in range(s // b + 1)
    )


def count(m, b, s):
    return upto(m, b, s) - upto(m, b, s - 1)


def unrank(v, m, b):
    s = m * (b - 1) // 2
    check(m > 0 and b >= 2 and 0 <= v < count(m, b, s))
    digits = []
    for r in range(m - 1, -1, -1):
        total = upto(r, b, s)
        # Digits below q occupy total - upto(r,b,s-q) consecutive ranks.
        lo, hi = 0, b
        while lo + 1 < hi:
            q = (lo + hi) // 2
            if total - upto(r, b, s - q) <= v:
                lo = q
            else:
                hi = q
        v -= total - upto(r, b, s - lo)
        digits.append(lo)
        s -= lo
    check(v == 0 and s == 0)
    return tuple(digits)


def rank(z, b):
    s = len(z) * (b - 1) // 2
    check(sum(z) == s and all(0 <= d < b for d in z))
    v = 0
    for r, d in zip(range(len(z) - 1, -1, -1), z):
        v += upto(r, b, s) - upto(r, b, s - d)
        s -= d
    return v


def center_by_convolution(m, b):
    a = [1]
    for _ in range(m):
        new = []
        cumul = 0
        for j in range(len(a) + b - 1):
            cumul += (a[j] if j < len(a) else 0) - (a[j - b] if j >= b else 0)
            new.append(cumul)
        a = new
    return a[m * (b - 1) // 2]


def main():
    n = 0
    for m in range(1, 6):
        for b in range(2, 6):
            pool = [
                z for z in product(range(b), repeat=m) if sum(z) == m * (b - 1) // 2
            ]
            check(len(pool) == count(m, b, m * (b - 1) // 2))
            for v, z in enumerate(pool):
                check(unrank(v, m, b) == z and rank(z, b) == v)
                n += 1
    print("Small codewords checked exhaustively:", n)
    print("m b middle_count full_chain_steps SF_d1 SF_d8 SL (512 round trips per row)")
    rng = Random(363)
    values = [0, 1, 2**128 - 2, 2**128 - 1] + [rng.getrandbits(128) for _ in range(508)]
    for m in (34, 33, 32, 31, 30, 29, 28, 27, 26, 25, 24, 23):
        b = next(j for j in range(2, 257) if count(m, j, m * (j - 1) // 2) >= 2**128)
        n = count(m, b, m * (b - 1) // 2)
        check(n == center_by_convolution(m, b))
        for v in values:
            check(rank(unrank(v, m, b), b) == v)
        print(m, b, n, m * (b - 1), 34 + 16 * m, 146 + 16 * m, 2977 + 80 * m)
    print("6144 rank round trips passed. This checks only the encoding.")


if __name__ == "__main__":
    main()
