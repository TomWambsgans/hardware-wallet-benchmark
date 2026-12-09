#!/usr/bin/env python3
"""Device measurements of the final-set app (ledger-app, TEST build "leanSPHINCS final TEST",
scripts/load.sh test): key generation and signatures timed over USB, every signature checked.

    .venv/bin/python host/bench.py [--sigs 20] [--again 10] [--out results/session-final/final-<time>.json]
    env/venv-speculos/bin/python host/bench.py --speculos PORT     # rehearsal under Speculos

  F1  key generation of the vector key 0 (tests/signer/vectors.json), in the app's own steps (60,000
      permutations, about 10 s each): wall-clock per APDU, permutations, public key = the vector's
  F2  --sigs signatures: the 4 vector messages first (bytes = the vectors'), then messages H(i);
      each verified by tests/signer/ref.py; per signature the wall-clock of the computing APDUs, of
      reading the 5,826 bytes, the permutations and their split by phase (GET_STATS), and whether it
      was the first signature under its top leaf (the middle tree is then built twice and a tag
      written: about 35,400 permutations more). Then the first --again messages are signed a
      second time: their top leaves have signed, which is the steady state of a key in use; the
      bytes must be the same as the first time.
  F3  INFO at the end: the counter equals the number of signatures (--sigs + --again)

Nothing here loads anything. At the first abnormal sign (USB error, reboot, unexpected screen) the
script stops; follow legacy-p99r/SAFETY.md. Wall-clock includes USB; the rate in signing is permutations divided
by the computing APDUs' wall-clock (each APDU's ~5 ms of USB included).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import pathlib
import statistics
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "signer"))
import ref  # noqa: E402

CLA, INFO, KEYGEN, PUBKEY, SIGN, GET_SIG, STATS = 0xE0, 1, 2, 3, 4, 5, 6
SIG_BYTES, CHUNK = 5826, 240
PHASES = ["grind", "fors", "wots_counter", "lower_trees", "top", "verify", "fors_again", "trees_again", "counters_again"]
# Expected permutations of a signature (tests/signer/costs.py): under a top leaf that has signed, the
# first under a top leaf, and what the same signature costs without the fault countermeasures.
EXPECT_LATER, EXPECT_FIRST, EXPECT_NO_CM = 165574, 200968, 105275
CM_ALL = 0x1F


def run(dev, ins, data):
    apdus, t_all = [], time.perf_counter()
    t = time.perf_counter()
    out = dev.apdu(CLA, ins, 0, 0, data, timeout_s=120)
    apdus.append((time.perf_counter() - t, int.from_bytes(out[1:5], "big")))
    while out[0] == 1:
        t = time.perf_counter()
        out = dev.apdu(CLA, ins, 1, 0, b"", timeout_s=120)
        apdus.append((time.perf_counter() - t, int.from_bytes(out[1:5], "big")))
    return apdus, int.from_bytes(out[5:9], "big"), time.perf_counter() - t_all


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigs", type=int, default=20)
    ap.add_argument("--again", type=int, default=10, help="how many of the first messages are signed a second time")
    ap.add_argument("--speculos", type=int, default=None, help="APDU port of a Speculos running the test build")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    if args.speculos:
        sys.path.insert(0, str(ROOT / "tests" / "emu"))
        from speculos_apdu import Speculos
        dev = Speculos(args.speculos)
    else:
        sys.path.insert(0, str(ROOT / "host"))
        from ledger_hid import Ledger
        dev = Ledger()
    name, version = dev.running_app()
    if name != "leanSPHINCS final TEST":
        raise SystemExit(f"open the TEST build first (scripts/load.sh test): running app is {name!r}")
    info = dev.apdu(CLA, INFO)
    if len(info) < 22 or info[21] != CM_ALL:
        raise SystemExit(f"this is not the build with every fault countermeasure and no injector (INFO {info.hex()}): stop")
    v = json.loads((ROOT / "tests" / "signer" / "vectors.json").read_text())["keys"][0]
    s = ref.params()
    rec = dict(app=name, version=version, transport="speculos" if args.speculos else "usb",
               started=datetime.datetime.now().isoformat(timespec="seconds"), info=info.hex())
    print(f"{name} {version}; INFO {info.hex()}")

    apdus, perms, wall = run(dev, KEYGEN, bytes.fromhex(v["seed"]))
    pk = dev.apdu(CLA, PUBKEY)
    if pk.hex() != v["pk"]:
        raise SystemExit("F1: the public key differs from the vector's: stop (legacy-p99r/SAFETY.md)")
    rec["F1_keygen"] = dict(seconds=wall, permutations=perms, apdus=[dict(s=a, perms=p) for a, p in apdus],
                            rate=perms / sum(a for a, _ in apdus))
    print(f"F1 key generation: {wall:.1f} s, {perms:,} permutations in {len(apdus)} APDUs "
          f"(longest {max(a for a, _ in apdus):.1f} s), {rec['F1_keygen']['rate']:,.0f} permutations/s; public key = vector's")

    def sign_one(label, m, vector_sig=None, same_as="vector"):
        apdus, perms, _ = run(dev, SIGN, m)
        t = time.perf_counter()
        sig = b"".join(dev.apdu(CLA, GET_SIG, j) for j in range(-(-SIG_BYTES // CHUNK)))
        t_read = time.perf_counter() - t
        st = dev.apdu(CLA, STATS)
        phases = {PHASES[q]: int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(len(PHASES))}
        first = phases["trees_again"] > 40000   # both lower trees were built twice
        ok = s.verify(pk, m, sig)[0]
        same = sig.hex() == vector_sig if vector_sig else None
        compute = sum(a for a, _ in apdus)
        print(f"{label}: {compute:.2f} s ({len(apdus)} APDUs) + {t_read:.2f} s to read, {perms:,} permutations "
              f"({perms / compute:,.0f}/s), {'first under its top leaf' if first else 'top leaf already used'}, "
              f"verified {ok}{'' if same is None else f', = {same_as} ' + str(same)}")
        if not ok or same is False:
            raise SystemExit("a signature failed its check: stop (legacy-p99r/SAFETY.md)")
        return dict(m=m.hex(), sig=sig.hex(), seconds=compute, read_seconds=t_read, permutations=perms, apdus=len(apdus),
                    longest_apdu_s=max(a for a, _ in apdus), phases=phases, first_under_its_top_leaf=first,
                    verified=ok, equals_vector=same)

    sigs = []
    for i in range(args.sigs):
        vec = v["sigs"][i] if i < len(v["sigs"]) else None
        m = bytes.fromhex(vec["m"]) if vec else hashlib.sha3_256(b"final bench %d" % i).digest() + bytes(4)
        sigs.append(sign_one(f"F2 signature {i}", m, vec["sig"] if vec else None))
    # The first messages again: their top leaves have signed now, so these are signatures of a key in
    # use (the tag in flash is compared, the middle tree is built once). The bytes must be the same.
    again = []
    for i in range(min(args.again, len(sigs))):
        r = sign_one(f"F2 signature {i} again", bytes.fromhex(sigs[i]["m"]), sigs[i]["sig"], "the first time")
        if r["first_under_its_top_leaf"]:
            raise SystemExit("F2: a top leaf that has signed was taken as new: stop")
        again.append(r)
    for x in sigs + again:
        del x["sig"]
    secs = [x["seconds"] for x in sigs]
    rate = sum(x["permutations"] for x in sigs) / sum(secs)
    rec["F2_signatures"] = dict(list=sigs, again=again, mean_s=statistics.mean(secs), max_s=max(secs), rate=rate,
                                first_uses=sum(x["first_under_its_top_leaf"] for x in sigs),
                                mean_first_s=statistics.mean([x["seconds"] for x in sigs if x["first_under_its_top_leaf"]] or [0]),
                                mean_again_s=statistics.mean([x["seconds"] for x in again] or [0]),
                                expected_s_at_rate=dict(top_leaf_already_used=EXPECT_LATER / rate, first_under_a_top_leaf=EXPECT_FIRST / rate,
                                                        without_countermeasures=EXPECT_NO_CM / rate))
    count = int.from_bytes(dev.apdu(CLA, INFO)[15:19], "big")
    rec["F3_counter"] = count
    print(f"F2: {len(sigs)} signatures ({rec['F2_signatures']['first_uses']} the first under their top leaf: mean "
          f"{rec['F2_signatures']['mean_first_s']:.2f} s), max {max(secs):.2f} s; {len(again)} signed again (top leaf already used): mean "
          f"{rec['F2_signatures']['mean_again_s']:.2f} s; {rate:,.0f} permutations/s in signing. Expected at this rate: "
          f"{EXPECT_LATER / rate:.1f} s under a top leaf that has signed ({EXPECT_LATER:,} permutations), {EXPECT_FIRST / rate:.1f} s "
          f"the first under a top leaf ({EXPECT_FIRST:,}); without the fault countermeasures {EXPECT_NO_CM / rate:.1f} s ({EXPECT_NO_CM:,})")
    print(f"F3: counter {count}")
    out = pathlib.Path(args.out or ROOT / "results" / "session-final" /
                       f"final-{datetime.datetime.now().strftime('%Y%m%dT%H%M%S')}{'-speculos' if args.speculos else ''}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rec, indent=1) + "\n")
    print(f"written {out}")


if __name__ == "__main__":
    main()
