"""Signing permutations law of SPEC.md section 5 (modelled from the exact component laws):
python3 checks/sign_law.py  (numpy). fixed = PRF_msg + FORS + WOTS secrets + chains + path mean + checks."""
import numpy as np, json, sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "host"))
import leansphincs_ref as L
alpha = float(L.wots_alpha())
stats = json.load(open("checks/stats.json"))
out = {}
for layout in (2, 1):
    e = L.expected_counts(layout)
    fixed = e["prf_msg"] + e["fors"] + e["wots_secrets"] + e["wots_chains"] + stats["path_cost_mean"] + e["check"]
    for s in (0, 512, 1023):
        p = float(L.grind_p(s))
        n = 1 << 20
        x = np.arange(n, dtype=float)
        g = np.zeros(n); g[1:] = p * (1 - p) ** (x[1:] - 1)
        c = np.zeros(n); c[1:] = alpha * (1 - alpha) ** (x[1:] - 1)
        conv = np.fft.irfft(np.fft.rfft(g, 2 * n) * np.fft.rfft(c, 2 * n), 2 * n)[:n]
        cdf = np.cumsum(np.clip(conv, 0, None))
        q = lambda pr: fixed + int(np.searchsorted(cdf, pr))
        out[f"layout{layout}_s{s}"] = {"fixed": fixed, "grind_mean": 1 / p, "counter_mean": 1 / alpha,
            "mean": fixed + 1 / p + 1 / alpha, "p50": q(0.5), "p95": q(0.95), "p99": q(0.99), "p999": q(0.999),
            "P_gt_35s_at_5.8K": float(1 - cdf[int(35 * 5800 - fixed)]),
            "seconds_mean_p99_at_5.8K": [round((fixed + 1 / p + 1 / alpha) / 5800, 2), round(q(0.99) / 5800, 2)]}
print(json.dumps(out, indent=1))
