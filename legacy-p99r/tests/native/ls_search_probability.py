"""The exact probability that a WOTS+C counter trial succeeds, and the expected number of trials.

    python3 -I tests/native/ls_search_probability.py [V] [T] [measured mean] [searches]

A trial hashes (key, message, counter) to V = 64 two-bit digits, uniform and independent under
the random-oracle model, and succeeds when they sum to T. The number of digit strings with sum
T is the coefficient of x^T in (1 + x + x^2 + x^3)^V; the probability is that over 4^V. The
search tries counters 0, 1, 2, ... so the number of trials is geometric with mean 1/p.
"""

import sys
from fractions import Fraction

V = int(sys.argv[1]) if len(sys.argv) > 1 else 64
T = int(sys.argv[2]) if len(sys.argv) > 2 else 127

# Coefficients of (1 + x + x^2 + x^3)^V, exact integers.
poly = [1]
for _ in range(V):
    nxt = [0] * (len(poly) + 3)
    for i, c in enumerate(poly):
        for d in range(4):
            nxt[i + d] += c
    poly = nxt
assert sum(poly) == 4**V
count = poly[T]
p = Fraction(count, 4**V)
mean = 1 / p
print(f"V = {V}, T = {T}: {count} of 4^{V} digit strings sum to {T}")
print(f"p = {float(p):.9e} (in lowest terms {p.numerator} / {p.denominator})")
print(f"expected trials 1/p = {float(mean):.2f}; median {float(mean) * 0.693147:.0f}; p99 {float(mean) * 4.60517:.0f}")
if len(sys.argv) > 4:
    measured, n = float(sys.argv[3]), int(sys.argv[4])
    # A geometric variable's standard deviation is sqrt(1 - p) / p, about the mean.
    se = float(mean) * float(1 - p) ** 0.5 / n**0.5
    z = (measured - float(mean)) / se
    print(f"measured mean {measured:.1f} over {n} searches: {100 * (measured / float(mean) - 1):+.2f} % from 1/p, "
          f"{z:+.2f} standard errors (standard error {se:.1f})")
    if abs(z) > 4:
        print("FAIL: the measured mean is more than 4 standard errors from 1/p")
        sys.exit(1)
