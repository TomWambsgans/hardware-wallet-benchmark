"""Find the least i such that signing vec_message(8) at state preload(1023) with test randomness
vec_rnd(10000 + i) accepts a used leaf (the acceptance coin's accept branch), for a reuse vector.
python3 -I checks/find_reuse.py  -> prints i"""
import sys, multiprocessing as mp
import os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "host"))
import leansphincs_ref as L
KEY, _ = L.make_key(L.VEC_SEED, L.VEC_EPOCH)
STATE = L.preload(1023)
M = L.vec_message(8)

def trial(i):
    rng = L.Rng(L.vec_rnd(10000 + i))
    r0 = L.prf_msg(KEY.sk_prf, rng.bytes(L.N), M)
    t = 0
    while True:
        r = L.add128(r0, t); t += 1
        idx, _ = L.digest_fields(L.keccak256(r + KEY.pk_seed + KEY.root + M + L.be32(0)))
        rank = KEY.rank(idx)
        if rank is None:
            continue
        if not L.get_bit(STATE, rank):
            return None
        ok, _ = L.coin(rng, 1023)
        if ok:
            return i

if __name__ == "__main__":
    with mp.get_context("fork").Pool(32) as pool:
        base = 0
        while True:
            res = [x for x in pool.map(trial, range(base, base + 2048), chunksize=16) if x is not None]
            if res:
                print(min(res)); break
            base += 2048
            print("searched", base, file=sys.stderr, flush=True)
