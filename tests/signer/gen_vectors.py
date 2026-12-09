#!/usr/bin/env python3
"""Test vectors of the final set from the reference (ref.py): keys and signatures, with the randomizer walk
length, the index and the WOTS+C counters of each signature.

    python3 -I tests/signer/gen_vectors.py > tests/signer/vectors.json     (needs pycryptodome)
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ref  # noqa: E402

SEEDS = [bytes(range(32)), bytes([0xA5] * 32), ref.H(b"leanSPHINCS final vector seed 3")]
MESSAGES = [bytes(36), bytes(range(36)), ref.H(b"m2") + b"\xff\x00\x01\x02", bytes([0xFF] * 36)]


def walk(s, m):
    """The number of randomizer steps the signer takes for m (ref.Scheme.sign's loop)."""
    out = ref.H(s.prf + s.P + ref.FRAME + m)
    n = s.n
    R0, step = int.from_bytes(out[:n], "little"), int.from_bytes(out[n:32], "little") | 1
    i = 0
    while True:
        R = ((R0 + i * step) % (1 << (8 * n))).to_bytes(n, "little")
        idx, _ = s.fields(s.digest(s.P, s.root, m, R))
        if (idx >> s.below(s.d - 1)) >> s.kept == 0:
            return i, idx
        i += 1


def main():
    s = ref.params()
    keys = []
    for seed in SEEDS:
        pk = s.keygen(seed)
        sigs = []
        for m in MESSAGES:
            sig = s.sign(m)
            ok, _ = s.verify(pk, m, sig)
            assert ok
            i, idx = walk(s, m)
            assert idx == s.last_index
            counters, at = [], s.n + s.k * (s.a + 1) * s.n
            for h in s.layers:
                counters.append(int.from_bytes(sig[at:at + 4], "big"))
                at += 4 + s.v * s.n + h * s.n
            sigs.append(dict(m=m.hex(), walk=i, idx=idx, counters=counters, sig=sig.hex()))
        keys.append(dict(seed=seed.hex(), P=s.P.hex(), prf=s.prf.hex(), root=s.root.hex(), pk=pk.hex(),
                         leaf0=s.top_levels[0][0].hex(), kept_root=s.top_levels[s.kept][0].hex(),
                         surrogates=[x.hex() for x in s.surrogates], sigs=sigs))
    json.dump(dict(source="lean-sphincs evm/gen.py at 3219d4a60eff6f85cf652e95063f60d66f98b703 (tests/signer/ref.py)",
                   n=s.n, layers=s.layers, w=s.w, T=s.T, k=s.k, a=s.a, kept=s.kept, sig_bytes=s.sig_size, keys=keys),
              sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
