"""Find the least i such that, in the state AFTER the vector `s1022` (preload(1022) plus the leaf
s1022 signed, which therefore has a tag), signing vec_message(9) with test randomness
vec_rnd(20000 + i) meets that leaf as its first kept leaf and the coin accepts it: a reuse of a
TAGGED leaf (SPEC 4.3, 6.2 vector `s1023_reuse_tagged`).

    python3 -I checks/find_reuse_tagged.py   -> prints i   (= REUSE_TAGGED_INDEX in the reference)

Filter first on the coin (bytes 16..19 of the DRBG's first block must be < 2^11 - 1023), which
costs two hashes per candidate; only then grind to the first kept leaf.
"""
import json, os, sys, multiprocessing as mp
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "host"))
import leansphincs_ref as L

KEY = L.Key(L.VEC_SEED, L.VEC_EPOCH)          # the kept table and the key values; no tree needed
with open(os.path.join(HERE, "..", "vectors.json")) as f:
    V = json.load(f)
S1022 = next(v for v in V["signatures"] if v["name"] == "s1022")
RANK = S1022["trace"]["rank"]
ROOT = bytes.fromhex(V["key"]["pk_root"])
M = L.vec_message(9)
S = 1023
BLOCK = 1 << 16


def trial_block(base):
    out = []
    for i in range(base, base + BLOCK):
        rnd = L.keccak256(b"leanSPHINCS-ledger-vector-rnd" + L.be32(20000 + i))
        blk = L.keccak256(L.TEST_RNG_TAG + rnd + L.be32(0))
        if int.from_bytes(blk[16:19], "big") >= L.KEPT - S:
            continue
        r0 = L.keccak256(KEY.sk_prf + blk[:16] + b"\x00" + bytes([len(L.SEED_TAG)]) + L.SEED_TAG + M)[:L.N]
        t = 0
        while True:
            r = L.add128(r0, t)
            t += 1
            d = L.keccak256(r + KEY.pk_seed + ROOT + M + L.be32(0))
            rank = KEY.rank(int.from_bytes(d[22:25], "big"))
            if rank is not None:
                break
        if rank == RANK:
            out.append(i)
    return out


if __name__ == "__main__":
    workers = min(32, os.cpu_count() or 1)
    with mp.get_context("fork").Pool(workers) as pool:
        base = 0
        while True:
            res = [x for part in pool.map(trial_block, range(base, base + workers * BLOCK, BLOCK)) for x in part]
            if res:
                print(min(res))
                break
            base += workers * BLOCK
            print("searched", base, file=sys.stderr, flush=True)
