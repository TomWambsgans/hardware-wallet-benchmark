"""Path-rebuild cost over every kept leaf, cache occupancy, slice plan: python3 -I checks/stats.py"""
import sys, json, math
import os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "host"))
import leansphincs_ref as L
key, info = L.make_key(L.VEC_SEED, L.VEC_EPOCH)
costs = []
for x in key.kept:
    L.KC.reset(); L.KC.phase = "path"
    L.path_nodes(key, x)
    costs.append(L.KC.counts["path"])
costs.sort()
occ = {z: sum(v is not None for v in key.cache[z]) for z in range(L.CACHE_LEVEL, L.H)}
# hypergeometric expectations (check_pick.keygen) for comparison
M, Nn = L.KEPT, 1 << L.H
def p_empty(sz):
    if Nn - sz < M:
        return 0.0
    return math.exp(math.lgamma(Nn - sz + 1) - math.lgamma(Nn - sz - M + 1) - math.lgamma(Nn + 1) + math.lgamma(Nn - M + 1))
EI = sum((Nn >> l) * (1 - p_empty(1 << l)) for l in range(1, L.H + 1))
out = {"path_cost_mean": sum(costs) / len(costs), "path_cost_median": costs[len(costs) // 2],
       "path_cost_p99": costs[int(0.99 * len(costs))], "path_cost_max": costs[-1], "path_cost_min": costs[0],
       "cache_written_per_level": occ, "cache_written_total": sum(occ.values()),
       "cache_slots_total": sum(1 << (L.H - z) for z in range(L.CACHE_LEVEL, L.H)),
       "keygen": info, "model_EI_nonempty_internal": EI, "model_surrogates": EI + 1 - M,
       "model_keygen_total": M * (32 + 192 + 8) + EI + (EI + 1 - M)}
print(json.dumps(out, indent=1))
