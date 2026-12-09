#!/usr/bin/env python3
"""Keccak-f permutations of a signature, by phase, measured on lsf_cli over N messages under vector
key 0, and what each fault countermeasure adds (ledger-app/src/crypto/lsf_dev.h, LSF_CM_*).

    python3 -I tests/signer/costs.py --cli tests/signer/build/lsf_cli [--n 400] [--json FILE]

The fixed parts are exact; the grinding into the kept subtree (2^13 attempts expected) and the three
WOTS+C counter searches (about 1,719 attempts each) vary by message, so the expected signature is
the fixed parts plus those expectations, and the measured means are printed next to it.
"""
import argparse
import hashlib
import json
import os
import statistics as st
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from check import Cli  # noqa: E402

PHASES = "grind fors counter tree top verify fors2 tree2 recheck".split()
GRIND = 1 << 13          # expected attempts of the randomizer walk: 2^22 / 2^9


def n_sum(v, q, s):
    """Number of v-digit base-q strings of digit sum s."""
    row = [1] + [0] * s
    for _ in range(v):
        new = [0] * (s + 1)
        acc = 0
        for i in range(s + 1):
            acc += row[i]
            if i >= q:
                acc -= row[i - q]
            new[i] = acc
        row = new
    return row[s]


TRIES = 16**36 / n_sum(36, 16, 340)   # expected counters tried per WOTS+C signature


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--n", type=int, default=400)
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    k = json.load(open(os.path.join(HERE, "vectors.json")))["keys"][0]
    cli = Cli(args.cli, args.run)
    cm = cli.cmd("cm")[1:]
    cli.cmd("keygen %s %d 0" % (k["seed"], 1 << 30))
    rows = {"first": [], "later": []}
    seen = set()
    for i in range(args.n):
        m = hashlib.sha256(b"cost %d" % i).digest() + bytes(4)
        top = int(cli.cmd("walk " + m.hex())[2])
        out = cli.cmd("sign %s %d 0" % (m.hex(), 1 << 30))
        assert out[0] == "sig", out[:3]
        rows["later" if top in seen else "first"].append([int(out[3])] + list(map(int, out[7:7 + len(PHASES)])))
        seen.add(top)
    cli.close()
    print("countermeasures compiled in (tags, middle, bottom, FORS, recheck): %s; %d signatures" % (" ".join(cm), args.n))
    res = {"cm": cm, "n": args.n, "tries_expected": TRIES}
    for kind in ("first", "later"):
        r = rows[kind]
        if not r:
            continue
        cols = list(zip(*r))
        mean = [st.mean(c) for c in cols]
        res[kind] = dict(n=len(r), total_mean=mean[0], phases_mean=dict(zip(PHASES, mean[1:])),
                         phases_min=dict(zip(PHASES, map(min, cols[1:]))), phases_max=dict(zip(PHASES, map(max, cols[1:]))))
        print("%-5s use of a top leaf, %3d signatures: mean %9.0f   %s" % (kind, len(r), mean[0], "  ".join(
            "%s %.0f" % (n, v) for n, v in zip(PHASES, mean[1:]))))
    # Everything but the walk and the counter searches is fixed (per kind of use): take it from a row.
    tags, recheck = cm[0] == "1", cm[4] == "1"

    def expected(row):
        return (1 + GRIND + (1 if tags else 0)) + row[2] + 3 * TRIES + row[4] + row[5] + row[6] + row[7] + row[8] + (3 * TRIES if recheck else 0)

    first = rows["first"][0]
    later = rows["later"][0] if rows["later"] else None
    print("fixed parts: FORS %d, the two lower trees %d, the top key %d, verification and records %d (first use) / %s (later), "
          "FORS again %d, trees again %d (first use) / %s (later)"
          % (first[2], first[4], first[5], first[6], later[6] if later else "-", first[7], first[8], later[8] if later else "-"))
    print("expected: the walk %d attempts, each counter search %.1f (three: %.0f)" % (GRIND, TRIES, 3 * TRIES))
    res["expected_first"] = expected(first)
    print("EXPECTED signature, a top leaf's first: %.0f permutations" % res["expected_first"])
    if later:
        res["expected_later"] = expected(later)
        print("EXPECTED signature, a top leaf that has signed: %.0f permutations" % res["expected_later"])
        res["fixed"] = dict(fors=later[2], trees=later[4], top=later[5], verify_later=later[6], verify_first=first[6],
                            fors2=later[7], tree2_later=later[8], tree2_first=first[8])
    if args.json:
        with open(args.json, "w") as f:
            json.dump(res, f, indent=1)
            f.write("\n")


if __name__ == "__main__":
    main()
