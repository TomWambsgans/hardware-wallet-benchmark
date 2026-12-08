"""Write the EVM verifier fixtures from vectors.json: python3 -I checks/make_evm_fixtures.py SPHINCS_LS_DIR
"" = the default key's 8 signatures; "-q" = the layout-1 key: its vector signature plus 3 more (messages 1..3,
test randomness vec_rnd(100 + i), state 0), so that the base suite's "another message" test has distinct messages."""
import sys, json, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "host"))
import leansphincs_ref as L
here = os.path.dirname(os.path.abspath(__file__))
d = json.load(open(os.path.join(here, "..", "vectors.json")))
def fx(pk, items):
    return {"h": 24, "k": 17, "a": 10, "T": 127, "w": 2, "v": 64, "kept": 11, "sigSize": 4420, "permutations": 289,
            "count": len(items), "pkSeed": "0x" + pk[:32] + "0" * 32, "pkRoot": "0x" + pk[32:] + "0" * 32,
            "vectors": [{"message": "0x" + m, "sig": "0x" + s} for m, s in items]}
a = fx(d["key"]["public_key"], [(v["message"], v["signature"]) for v in d["signatures"]])
o = d["layout_one_prf"]
key1, _ = L.make_key(bytes.fromhex(d["key"]["seed"]), d["key"]["epoch"], L.LAYOUT_ONE_PRF)
assert key1.pk_bytes().hex() == o["key"]["public_key"]
items = [(o["signature"]["message"], o["signature"]["signature"])]
for i in range(1, 4):
    st = L.preload(0)
    sig = L.sign(key1, L.vec_message(i), st, L.Rng(L.vec_rnd(100 + i)))
    items.append((L.vec_message(i).hex(), sig.hex()))
b = fx(o["key"]["public_key"], items)
D = os.path.join(sys.argv[1], "test", "fixtures")
json.dump(a, open(os.path.join(D, "ls1-LedgerP99r.json"), "w"), indent=1)
json.dump(b, open(os.path.join(D, "ls1-LedgerP99r-q.json"), "w"), indent=1)
print("fixtures written:", len(a["vectors"]), len(b["vectors"]))
