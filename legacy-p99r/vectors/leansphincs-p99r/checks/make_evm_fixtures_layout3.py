"""EVM verifier fixtures from vectors_layout3.json: python3 -I checks/make_evm_fixtures_layout3.py SPHINCS_LS_DIR
Writes test/fixtures/ls1-LedgerP99r.json = the layout-3 key's 8 signatures (the "-q" fixture of the
directory, the layout-1 key, is left as it is). Use a COPY of the verifier checkout."""
import sys, json, os
here = os.path.dirname(os.path.abspath(__file__))
d = json.load(open(os.path.join(here, "..", "vectors_layout3.json")))
pk = d["key"]["public_key"]
items = [(v["message"], v["signature"]) for v in d["signatures"]]
a = {"h": 24, "k": 17, "a": 10, "T": 127, "w": 2, "v": 64, "kept": 11, "sigSize": 4420, "permutations": 289,
     "count": len(items), "pkSeed": "0x" + pk[:32] + "0" * 32, "pkRoot": "0x" + pk[32:] + "0" * 32,
     "vectors": [{"message": "0x" + m, "sig": "0x" + s} for m, s in items]}
json.dump(a, open(os.path.join(sys.argv[1], "test", "fixtures", "ls1-LedgerP99r.json"), "w"), indent=1)
print("fixtures written:", len(a["vectors"]))
