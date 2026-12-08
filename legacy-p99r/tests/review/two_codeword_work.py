# Work of a WOTS+C forgery from two codewords of one key (P99r: v=64, w=4, T=127):
# P(a uniform Enc output sums to T and dominates the per-chain minima). Random admissible pairs.
import random, math, sys
V, T = 64, 127
def count_dom(m):
    dp = {0: 1}
    for mi in m:
        nd = {}
        for s, c in dp.items():
            for z in range(mi, 4):
                if s + z <= T: nd[s + z] = nd.get(s + z, 0) + c
        dp = nd
    return dp.get(T, 0)
# sample admissible codewords uniformly: rejection on uniform digit strings is slow; use DP sampling
ways = [[0]*(T+1) for _ in range(V+1)]; ways[V][0] = 1
for i in range(V-1, -1, -1):
    for s in range(T+1):
        ways[i][s] = sum(ways[i+1][s-z] for z in range(4) if s-z >= 0)
def sample(rng):
    out, s = [], T
    for i in range(V):
        r = rng.randrange(ways[i][s]); 
        for z in range(4):
            if s-z >= 0:
                if r < ways[i+1][s-z]: out.append(z); s -= z; break
                r -= ways[i+1][s-z]
    return out
rng = random.Random(1)
logs = []
for _ in range(int(sys.argv[1]) if len(sys.argv) > 1 else 200):
    a, b = sample(rng), sample(rng)
    logs.append(math.log2(count_dom([min(x, y) for x, y in zip(a, b)]) / 4**V))
logs.sort()
print("pairs %d: log2 P per Enc call: min %.1f median %.1f max %.1f" % (len(logs), logs[0], logs[len(logs)//2], logs[-1]))
