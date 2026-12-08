"""Known-answer test of host/leansphincs_ref.py against vectors/leansphincs-p99r (about 10 s):
    python3 -I host/test_leansphincs_ref.py"""
import os, sys, json, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import leansphincs_ref as L
VEC = os.path.join(HERE, "..", "vectors", "leansphincs-p99r")


class KnownAnswers(unittest.TestCase):
    def test_vectors(self):
        self.assertTrue(L.check_vectors(VEC))

    def test_refusal_and_corruption(self):
        d = json.load(open(os.path.join(VEC, "vectors.json")))
        key, _ = L.make_key(bytes.fromhex(d["key"]["seed"]), d["key"]["epoch"])
        st = bytearray(bytes.fromhex(d["refusal"]["state"]))
        with self.assertRaises(L.Refused):
            L.sign(key, bytes.fromhex(d["refusal"]["message"]), st, L.Rng(bytes.fromhex(d["refusal"]["test_rnd_seed"])))
        self.assertEqual(st.hex(), d["refusal"]["state"])
        v = d["signatures"][0]
        sig = bytearray(bytes.fromhex(v["signature"]))
        sig[2996] ^= 1
        self.assertFalse(L.verify(key.pk_bytes(), bytes.fromhex(v["message"]), bytes(sig)))

    def test_counts(self):
        e = L.expected_counts(2)
        self.assertEqual(e["fors"], 43506)
        self.assertEqual(L.VERIFY_PERMS, 289)


if __name__ == "__main__":
    unittest.main()
